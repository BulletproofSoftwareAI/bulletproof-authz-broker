"""The single, versioned policy source of truth (PRD §5.3, F0.7).

Every grant, mode, identity binding, credential mapping and adapter setting
comes from ONE YAML file. It is validated strictly when loaded: an unknown
key, a malformed pattern or an unknown classification fails the load, and the
PDP refuses to start (or keeps the previous policy on reload) rather than run
a policy that does not say what the operator thinks it says.

``policy_version`` is the operator's label; ``policy_digest`` (sha256 over the
canonical parsed document) identifies the exact content and is written to the
ledger whenever a policy is activated.
"""

from __future__ import annotations

import contextlib
import os
import re
import stat
import tempfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, Optional

import yaml

from .canonical import digest
from .mail import EmailSettings, MailPolicyError, parse_email_settings
from .grant import (
    EMPTY_GRANT,
    PERIODS,
    Budget,
    Grant,
    GrantError,
    TimeWindow,
    parse_weekly,
    validate_capability,
    validate_capability_pattern,
    validate_reach_pattern,
)

DEFAULT_LEVELS = ("public", "internal", "confidential", "restricted")
MODES = ("observe", "enforce")
_AGENT_CLASS_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}\Z")
_VERB_RE = re.compile(r"^(\*|[a-z0-9_][a-z0-9_-]{0,63})\Z")
_CURRENCY_RE = re.compile(r"^[A-Z]{3}\Z")


class PolicyError(ValueError):
    """The policy document is invalid."""


def _expect_keys(obj: Any, where: str, allowed: set[str], required: set[str] = frozenset()) -> dict:
    if not isinstance(obj, dict):
        raise PolicyError(f"{where} must be a mapping")
    unknown = set(obj) - allowed
    if unknown:
        raise PolicyError(f"{where}: unknown key(s) {sorted(unknown)} (allowed: {sorted(allowed)})")
    missing = required - set(obj)
    if missing:
        raise PolicyError(f"{where}: missing required key(s) {sorted(missing)}")
    return obj


def parse_decimal(value: Any, where: str) -> Decimal:
    """Amounts are quoted strings or integers; YAML floats are refused."""
    if isinstance(value, bool) or isinstance(value, float):
        raise PolicyError(f"{where}: write amounts as a quoted string (e.g. \"50.00\") or an integer")
    try:
        d = Decimal(str(value))
    except InvalidOperation as exc:
        raise PolicyError(f"{where}: {value!r} is not a decimal amount") from exc
    if not d.is_finite() or d < 0:
        raise PolicyError(f"{where}: amount must be a finite non-negative decimal")
    return d


def _parse_dt(value: Any, where: str) -> Optional[datetime]:
    if value is None:
        return None
    if isinstance(value, datetime):
        dt = value
    else:
        try:
            dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        except ValueError as exc:
            raise PolicyError(f"{where}: {value!r} is not an ISO-8601 timestamp") from exc
    if dt.tzinfo is None:
        raise PolicyError(f"{where}: timestamp must carry a timezone (use Z for UTC)")
    return dt.astimezone(timezone.utc)


def _parse_caps(raw: Any, where: str) -> dict[str, frozenset[str]]:
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise PolicyError(f"{where} must map capability -> [verbs]")
    out: dict[str, frozenset[str]] = {}
    for cap, verbs in raw.items():
        try:
            validate_capability_pattern(cap)
        except GrantError as exc:
            raise PolicyError(f"{where}: {exc}") from exc
        if verbs is None:
            verbs = ["*"]
        if not isinstance(verbs, list) or not verbs:
            raise PolicyError(f"{where}.{cap}: verbs must be a non-empty list (use ['*'] for any verb)")
        for v in verbs:
            if not isinstance(v, str) or not _VERB_RE.match(v):
                raise PolicyError(f"{where}.{cap}: invalid verb {v!r}")
        out[cap] = frozenset(verbs)
    return out


def parse_grant(raw: Any, where: str, levels: tuple[str, ...]) -> Grant:
    if raw is None:
        return EMPTY_GRANT
    _expect_keys(raw, where, {"capabilities", "ceiling", "reach", "time", "budget", "escalate", "tainted_escalate"})
    caps = _parse_caps(raw.get("capabilities"), f"{where}.capabilities")
    ceiling = raw.get("ceiling")
    if ceiling is not None and ceiling not in levels:
        raise PolicyError(f"{where}.ceiling: {ceiling!r} is not one of classification_levels {list(levels)}")
    reach_raw = raw.get("reach") or []
    if not isinstance(reach_raw, list):
        raise PolicyError(f"{where}.reach must be a list")
    try:
        reach = frozenset(validate_reach_pattern(r) for r in reach_raw)
    except GrantError as exc:
        raise PolicyError(f"{where}.reach: {exc}") from exc

    window = TimeWindow()
    t = raw.get("time")
    if t is not None:
        _expect_keys(t, f"{where}.time", {"not_before", "not_after", "windows"})
        try:
            weekly = parse_weekly(t["windows"]) if t.get("windows") is not None else TimeWindow().weekly
        except GrantError as exc:
            raise PolicyError(f"{where}.time.windows: {exc}") from exc
        window = TimeWindow(
            _parse_dt(t.get("not_before"), f"{where}.time.not_before"),
            _parse_dt(t.get("not_after"), f"{where}.time.not_after"),
            weekly,
        )
        if window.not_before and window.not_after and window.not_before >= window.not_after:
            raise PolicyError(f"{where}.time: not_before must be earlier than not_after")

    budget = None
    b = raw.get("budget")
    if b is not None:
        _expect_keys(b, f"{where}.budget", {"limit", "currency", "period"}, {"limit", "currency"})
        cur = b["currency"]
        if not isinstance(cur, str) or not _CURRENCY_RE.match(cur):
            raise PolicyError(f"{where}.budget.currency must be a 3-letter ISO 4217 code")
        period = b.get("period", "day")
        if period not in PERIODS:
            raise PolicyError(f"{where}.budget.period must be one of {PERIODS}")
        budget = Budget(parse_decimal(b["limit"], f"{where}.budget.limit"), cur, period)

    esc_caps: dict[str, frozenset[str]] = {}
    esc_above = None
    e = raw.get("escalate")
    if e is not None:
        _expect_keys(e, f"{where}.escalate", {"capabilities", "above_amount"})
        esc_caps = _parse_caps(e.get("capabilities"), f"{where}.escalate.capabilities")
        if e.get("above_amount") is not None:
            esc_above = parse_decimal(e["above_amount"], f"{where}.escalate.above_amount")

    tainted = raw.get("tainted_escalate") or []
    if not isinstance(tainted, list):
        raise PolicyError(f"{where}.tainted_escalate must be a list of capability patterns")
    try:
        tainted_set = frozenset(validate_capability_pattern(c) for c in tainted)
    except GrantError as exc:
        raise PolicyError(f"{where}.tainted_escalate: {exc}") from exc

    return Grant(caps, ceiling, reach, window, budget, esc_caps, esc_above, tainted_set)


@dataclass(frozen=True)
class CredentialMapping:
    ref: str
    ttl_s: int
    inject: str = "authorization_bearer"  # how the PEP presents it


@dataclass(frozen=True)
class AgentPolicy:
    agent_class: str
    mode: str
    identities: frozenset[str]
    versions: frozenset[str]
    grant: Grant
    credentials: dict[str, CredentialMapping]
    description: str = ""


@dataclass(frozen=True)
class Policy:
    version: str
    digest: str
    levels: tuple[str, ...]
    agents: dict[str, AgentPolicy]
    delegation_capabilities: frozenset[str]
    delegation_max_age_s: int
    delegation_max_depth: int
    decision_ttl_s: int
    approval_ttl_s: int
    identity: dict
    web: dict
    email: EmailSettings
    federation: dict
    raw: dict = field(repr=False, default_factory=dict)
    detection: "DetectionSettings" = field(default_factory=lambda: DetectionSettings(("internal",), {}))
    #: Each identity binding named directly (not ``card-issuer:``) -> its one agent class.
    direct_bindings: dict[str, str] = field(default_factory=dict)

    def agent(self, agent_class: str) -> Optional[AgentPolicy]:
        return self.agents.get(agent_class)

    def rank(self, label: str) -> int:
        return self.levels.index(label)


# AgentXDR's data-sensitivity scale (its ``Sensitivity`` enum).
XDR_SENSITIVITIES = ("public", "internal", "sensitive", "secret")
# Default mapping from classification labels to that scale: the AgentXDR names
# map to themselves, and the default levels' two upper labels map up.
DEFAULT_SENSITIVITY = {"public": "public", "internal": "internal", "confidential": "sensitive",
                       "restricted": "secret", "sensitive": "sensitive", "secret": "secret"}


@dataclass(frozen=True)
class DetectionSettings:
    """What the AgentXDR hold check (:mod:`aab.detection`) sends about a call's data flow.

    ``trusted_reach``: reach patterns whose destination is a trusted sink; any
    other reach is untrusted. ``sensitivity``: classification label ->
    AgentXDR sensitivity. A label with no entry sends no sensitivity.
    """

    trusted_reach: tuple[str, ...]
    sensitivity: dict[str, str]


_TOP_KEYS = {
    "detection",
    "policy_version",
    "classification_levels",
    "delegation",
    "decisions",
    "identity",
    "agents",
    "web",
    "email",
    "federation",
}


def _validate_ref(ref: Any, where: str) -> str:
    if not isinstance(ref, str) or not re.match(r"^(vault|vault\+post|dev)://[A-Za-z0-9_./-]{1,512}\Z", ref):
        raise PolicyError(f"{where}: credential ref must look like vault://<path>, vault+post://<path> or dev://<name>")
    if ".." in ref:
        raise PolicyError(f"{where}: credential ref may not contain '..'")
    return ref


def parse_policy(doc: Any) -> Policy:
    _expect_keys(doc, "policy", _TOP_KEYS, {"policy_version", "agents"})
    version = doc["policy_version"]
    if not isinstance(version, str) or not version.strip() or len(version) > 100:
        raise PolicyError("policy_version must be a non-empty string")
    levels_raw = doc.get("classification_levels", list(DEFAULT_LEVELS))
    if (
        not isinstance(levels_raw, list)
        or len(levels_raw) < 2
        or len(set(levels_raw)) != len(levels_raw)
        or not all(isinstance(x, str) and re.match(r"^[a-z0-9_-]{1,64}\Z", x) for x in levels_raw)
    ):
        raise PolicyError("classification_levels must be a list of >= 2 distinct lower-case labels, least sensitive first")
    levels = tuple(levels_raw)

    deleg = _expect_keys(doc.get("delegation") or {}, "delegation", {"capabilities", "max_age_s", "max_depth"})
    dcaps = deleg.get("capabilities", ["a2a.invoke"])
    if not isinstance(dcaps, list) or not dcaps:
        raise PolicyError("delegation.capabilities must be a non-empty list")
    try:
        dcaps_set = frozenset(validate_capability_pattern(c) for c in dcaps)
    except GrantError as exc:
        raise PolicyError(f"delegation.capabilities: {exc}") from exc
    max_age = _int(deleg.get("max_age_s", 3600), "delegation.max_age_s", 1, 30 * 86400)
    max_depth = _int(deleg.get("max_depth", 8), "delegation.max_depth", 1, 64)

    dec = _expect_keys(doc.get("decisions") or {}, "decisions", {"ttl_s", "approval_ttl_s"})
    decision_ttl = _int(dec.get("ttl_s", 60), "decisions.ttl_s", 1, 3600)
    approval_ttl = _int(dec.get("approval_ttl_s", 3600), "decisions.approval_ttl_s", 1, 7 * 86400)

    agents_raw = doc.get("agents") or {}
    if not isinstance(agents_raw, dict):
        raise PolicyError("agents must map agent_class -> definition")
    agents: dict[str, AgentPolicy] = {}
    for cls, a in agents_raw.items():
        where = f"agents.{cls}"
        if not isinstance(cls, str) or not _AGENT_CLASS_RE.match(cls):
            # Never echo the rejected name: name the field and the rule only.
            raise PolicyError(
                "agents: an agent_class name must be 1-128 characters of letters, digits and _ . : / -,"
                " starting with a letter or digit"
            )
        _expect_keys(a, where, {"mode", "identities", "versions", "grant", "credentials", "description"}, {"identities"})
        mode = a.get("mode", "observe")
        if mode not in MODES:
            raise PolicyError(f"{where}.mode must be one of {MODES}")
        ids = a.get("identities")
        if not isinstance(ids, list) or not ids or not all(isinstance(i, str) and 0 < len(i) <= 512 for i in ids):
            raise PolicyError(f"{where}.identities must be a non-empty list of identity bindings")
        versions = a.get("versions") or []
        if not isinstance(versions, list) or not all(isinstance(v, str) and v.startswith("sha256:") for v in versions):
            raise PolicyError(f"{where}.versions must be a list of sha256:<hex> content hashes")
        grant = parse_grant(a.get("grant"), f"{where}.grant", levels)
        creds_raw = a.get("credentials") or {}
        if not isinstance(creds_raw, dict):
            raise PolicyError(f"{where}.credentials must map capability -> {{ref, ttl_s}}")
        creds: dict[str, CredentialMapping] = {}
        for cap, c in creds_raw.items():
            cw = f"{where}.credentials.{cap}"
            try:
                validate_capability_pattern(cap)
            except GrantError as exc:
                raise PolicyError(f"{cw}: {exc}") from exc
            _expect_keys(c, cw, {"ref", "ttl_s", "inject"}, {"ref"})
            inject = c.get("inject", "authorization_bearer")
            if inject not in ("authorization_bearer", "header", "env_free_handle"):
                raise PolicyError(f"{cw}.inject must be authorization_bearer, header or env_free_handle")
            creds[cap] = CredentialMapping(_validate_ref(c["ref"], cw), _int(c.get("ttl_s", 300), f"{cw}.ttl_s", 1, 3600), inject)
        agents[cls] = AgentPolicy(
            cls,
            mode,
            frozenset(ids),
            frozenset(versions),
            grant,
            creds,
            str(a.get("description", ""))[:500],
        )
    direct_bindings = _refuse_shared_bindings(agents)

    identity = doc.get("identity") or {}
    _expect_keys(identity, "identity", {"audience", "proof_max_age_s", "spiffe", "agent_card", "did"})
    web = doc.get("web") or {}
    _expect_keys(web, "web", {"converter_url", "allowed_ports", "max_bytes", "timeout_s"})
    cu = web.get("converter_url")
    if cu is not None and (not isinstance(cu, str) or not re.match(r"^https?://[^\s/@]+(/[^\s]*)?\Z", cu)):
        raise PolicyError("web.converter_url must be an http(s) URL without credentials")
    ports = web.get("allowed_ports", [80, 443])
    if not isinstance(ports, list) or not ports or not all(isinstance(x, int) and not isinstance(x, bool) and 1 <= x <= 65535 for x in ports):
        raise PolicyError("web.allowed_ports must be a non-empty list of ports")
    _int(web.get("max_bytes", 5_000_000), "web.max_bytes", 1024, 100_000_000)
    t = web.get("timeout_s", 30)
    if isinstance(t, bool) or not isinstance(t, (int, float)) or not 0 < t <= 300:
        raise PolicyError("web.timeout_s must be a number in (0, 300]")
    try:
        email = parse_email_settings(doc.get("email"), levels, _exact_capability, validate_reach_pattern)
    except MailPolicyError as exc:
        raise PolicyError(str(exc)) from exc
    federation = doc.get("federation") or {}
    _expect_keys(federation, "federation", {"peers", "min_reputation", "report_quota_per_day", "report_max_age_days", "publish"})
    mr = federation.get("min_reputation", 0.0)
    if isinstance(mr, bool) or not isinstance(mr, (int, float)) or not 0 <= mr <= 1:
        raise PolicyError("federation.min_reputation must be a number in [0, 1]")
    _int(federation.get("report_quota_per_day", 100), "federation.report_quota_per_day", 0, 100000)
    _int(federation.get("report_max_age_days", 30), "federation.report_max_age_days", 1, 365)
    pub = federation.get("publish") or {}
    if not isinstance(pub, dict):
        raise PolicyError("federation.publish must map agent class -> card fields")
    for cls, entry in pub.items():
        where = f"federation.publish.{cls}"
        if cls not in agents:
            raise PolicyError(f"{where}: agent class is not in policy")
        _expect_keys(entry or {}, where, {"capabilities", "endpoints", "description", "lifetime_days"})
        for k in ("capabilities", "endpoints"):
            v = (entry or {}).get(k) or []
            if not isinstance(v, list) or not all(isinstance(x, str) and 0 < len(x) <= 300 for x in v):
                raise PolicyError(f"{where}.{k} must be a list of strings")
        for e in (entry or {}).get("endpoints") or []:
            if not e.startswith("https://"):
                raise PolicyError(f"{where}.endpoints must be https:// URLs")
        _int((entry or {}).get("lifetime_days", 7), f"{where}.lifetime_days", 1, 90)

    det = _expect_keys(doc.get("detection") or {}, "detection", {"trusted_reach", "sensitivity"})
    tr = det.get("trusted_reach", ["internal"])
    if not isinstance(tr, list) or not all(isinstance(x, str) for x in tr):
        raise PolicyError("detection.trusted_reach must be a list of reach patterns")
    try:
        trusted_reach = tuple(validate_reach_pattern(x) for x in tr)
    except GrantError as exc:
        raise PolicyError(f"detection.trusted_reach: {exc}") from exc
    if "sensitivity" in det:
        sens = det["sensitivity"]
        if not isinstance(sens, dict):
            raise PolicyError("detection.sensitivity must map classification label -> AgentXDR sensitivity")
        for label, value in sens.items():
            if label not in levels:
                raise PolicyError(f"detection.sensitivity: {label!r} is not one of classification_levels {list(levels)}")
            if value not in XDR_SENSITIVITIES:
                raise PolicyError(f"detection.sensitivity.{label} must be one of {list(XDR_SENSITIVITIES)}")
        sensitivity = dict(sens)
    else:
        sensitivity = {k: v for k, v in DEFAULT_SENSITIVITY.items() if k in levels}

    return Policy(
        version=version,
        digest=digest(_jsonable(doc)),
        levels=levels,
        agents=agents,
        delegation_capabilities=dcaps_set,
        delegation_max_age_s=max_age,
        delegation_max_depth=max_depth,
        decision_ttl_s=decision_ttl,
        approval_ttl_s=approval_ttl,
        identity=identity,
        web=web,
        email=email,
        federation=federation,
        raw=doc,
        detection=DetectionSettings(trusted_reach, sensitivity),
        direct_bindings=direct_bindings,
    )


def _exact_capability(cap: str) -> None:
    if not validate_capability(cap):
        raise GrantError("capability must be an exact name like 'payments.transfer'")


def _int(value: Any, where: str, lo: int, hi: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not lo <= value <= hi:
        raise PolicyError(f"{where} must be an integer in [{lo}, {hi}]")
    return value


def _jsonable(value: Any) -> Any:
    """YAML values (dates, floats) as canonical-encodable JSON values."""
    if isinstance(value, dict):
        return {str(k): _jsonable(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_jsonable(v) for v in value]
    if isinstance(value, (datetime,)):
        return value.isoformat()
    if isinstance(value, float):
        return repr(value)
    if value is None or isinstance(value, (bool, int, str)):
        return value
    return str(value)


def _refuse_shared_bindings(agents: dict[str, "AgentPolicy"]) -> dict[str, str]:
    """One identity binding names one agent class.

    A key listed under two classes could act as either, so a containment aimed
    at one class (AgentXDR freezes the class a key is bound to) would leave the
    same key working under the other. ``card-issuer:<did>`` is exempt: an
    issuer may vouch for many classes, and each card attests its one class,
    which the binding check enforces; and the engine refuses a key named here
    for one class when it presents a card for another. The error names the
    classes, never the binding (it may be a key the operator would rather not
    print). Returns binding -> class for the bindings named directly.
    """
    seen: dict[str, str] = {}
    for cls in sorted(agents):
        for b in sorted(agents[cls].identities):
            if b.startswith("card-issuer:"):
                continue
            other = seen.setdefault(b, cls)
            if other != cls:
                raise PolicyError(
                    f"agents.{other} and agents.{cls} list the same identity binding;"
                    " bind each identity to one agent class (card-issuer: bindings excepted)"
                )
    return seen


def load_policy(path: str | os.PathLike) -> Policy:
    p = Path(path)
    try:
        text = p.read_text(encoding="utf-8")
    except OSError as exc:
        raise PolicyError(f"cannot read policy file {p}: {exc.strerror}") from exc
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise PolicyError(f"policy file {p} is not valid YAML: {exc}") from exc
    return parse_policy(doc)


def dump_policy(doc: dict, path: str | os.PathLike) -> None:
    """Validate then atomically write a policy document."""
    parse_policy(doc)  # never write a policy that would not load
    write_policy_text(path, yaml.safe_dump(doc, sort_keys=False, allow_unicode=True))


def write_policy_text(path: str | os.PathLike, text: str) -> None:
    """Atomically replace the policy file (unique temp file + rename), keeping its file mode.

    The temp file is unique per call, so the CLI and the API never write the same one.
    """
    p = Path(path)
    fd, tmp = tempfile.mkstemp(dir=p.parent, prefix=f".{p.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        if p.exists():
            os.chmod(tmp, stat.S_IMODE(p.stat().st_mode))
        os.replace(tmp, p)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise
