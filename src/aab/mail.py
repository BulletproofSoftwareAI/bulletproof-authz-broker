"""Email policy: typed intents and the adapter's settings (PRD Phase 2, App. B.3).

A **typed intent** is how a counterparty's agent asks for something by mail.
It travels as a MIME part ``application/vnd.aab.intent+jws``: a compact JWS
(EdDSA) signed by the sending agent's ``did:key`` with these claims::

    iss, sub        the sender's did:key
    aud             the receiving PDP's audience (identity.audience)
    iat, exp        exp - iat <= email.replay_window_s (store-and-forward)
    jti             single-use nonce; the PDP refuses a second use (F2.5)
    agent_class, agent_version, agent_instance
    msg             {"from": addr, "to": [addr, ...], "message_id": "<...>",
                     "body_sha256": hex (optional)}
    intent          {"type": "<intent type>", "params": {...}}

The policy declares each intent type and how it maps to a ``/v1/decide``
request. Both the email PEP (to build the request) and the PDP (to check the
request matches what the sender signed) use :meth:`IntentSpec.to_action`, so a
PEP cannot turn a signed "pay invoice 7 for 40 EUR" into anything else.

Prose never maps to an intent. Free text is triaged for a human, never parsed
into an action.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
from typing import Any, Optional

INTENT_MEDIA_TYPE = "application/vnd.aab.intent+jws"
SEAL_MEDIA_TYPE = "application/vnd.aab.seal+jws"  # same claims, no intent: authenticates prose
DECISION_MEDIA_TYPE = "application/vnd.aab.decision+json"
JTI_RE = re.compile(r"^[A-Za-z0-9_-]{16,128}$")
_ID_RE = re.compile(r"^[A-Za-z0-9._:@-]{1,128}$")
_CUR_RE = re.compile(r"^[A-Z]{3}$")
_INTENT_TYPE_RE = re.compile(r"^[a-z][a-z0-9_-]*(\.[a-z0-9_-]+)*$")
_TEMPLATE_RE = re.compile(r"\{([a-z_][a-z0-9_]*)\}")
_DOMAIN_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,62})(\.[a-z0-9]([a-z0-9-]{0,62}))+$")
PARAM_TYPES = ("id", "string", "decimal", "currency", "int", "enum")

DEFAULT_TRIAGE = {
    "money_terms": [
        "wire", "transfer", "payment", "pay ", "invoice", "bank", "iban", "swift", "routing number",
        "account number", "remit", "gift card", "crypto", "bitcoin", "refund",
    ],
    "credential_terms": ["password", "passcode", "login", "log in", "sign in", "verify your account", "mfa", "2fa", "one-time code", "api key", "token"],
    "urgency_terms": ["urgent", "immediately", "asap", "right away", "today", "confidential", "do not tell", "don't tell", "before end of day"],
    "max_summary_chars": 800,
}


class MailPolicyError(ValueError):
    pass


class IntentError(ValueError):
    """The intent does not satisfy its declared schema."""


@dataclass(frozen=True)
class ParamSpec:
    name: str
    type: str
    required: bool = True
    max_len: int = 256
    values: tuple[str, ...] = ()

    def coerce(self, v: Any) -> Any:
        if self.type == "id":
            if not isinstance(v, str) or not _ID_RE.match(v):
                raise IntentError(f"param {self.name}: must be an id ([A-Za-z0-9._:@-], at most 128)")
            return v
        if self.type == "string":
            if not isinstance(v, str) or len(v) > self.max_len:
                raise IntentError(f"param {self.name}: must be a string of at most {self.max_len} characters")
            return v
        if self.type == "decimal":
            # Strings only: JSON numbers are binary floats.
            if not isinstance(v, str) or not re.match(r"^\d{1,15}(\.\d{1,6})?$", v):
                raise IntentError(f"param {self.name}: must be a non-negative decimal string")
            try:
                return Decimal(v)
            except InvalidOperation:
                raise IntentError(f"param {self.name}: invalid decimal") from None
        if self.type == "currency":
            if not isinstance(v, str) or not _CUR_RE.match(v):
                raise IntentError(f"param {self.name}: must be a 3-letter currency code")
            return v
        if self.type == "int":
            if not isinstance(v, int) or isinstance(v, bool) or not -(2**53) < v < 2**53:
                raise IntentError(f"param {self.name}: must be an integer")
            return v
        if self.type == "enum":
            if v not in self.values:
                raise IntentError(f"param {self.name}: must be one of {list(self.values)}")
            return v
        raise IntentError(f"param {self.name}: unknown type")


@dataclass(frozen=True)
class IntentSpec:
    type: str
    capability: str
    verb: str
    resource: str  # template over id/enum/int params and {sender_domain}
    classification: str
    reach: Optional[str]  # template, same fields
    amount: Optional[str]  # name of a decimal param
    currency: Optional[str]  # name of a currency param
    params: dict[str, ParamSpec]
    description: str = ""

    def validate(self, raw: Any) -> dict[str, Any]:
        if not isinstance(raw, dict):
            raise IntentError("intent params must be an object")
        unknown = set(raw) - set(self.params)
        if unknown:
            raise IntentError(f"unknown params: {sorted(unknown)}")
        out: dict[str, Any] = {}
        for name, p in self.params.items():
            if name not in raw:
                if p.required:
                    raise IntentError(f"missing param {name}")
                continue
            out[name] = p.coerce(raw[name])
        return out

    def to_action(self, raw_params: Any, sender: str) -> dict[str, Any]:
        """The exact decide fields this intent stands for. Raises IntentError."""
        params = self.validate(raw_params)
        domain = sender_domain(sender)
        if domain is None:
            raise IntentError("sender address has no valid domain")
        fields = {k: str(v) for k, v in params.items()}
        fields["sender_domain"] = domain

        def render(t: str) -> str:
            def sub(m: re.Match) -> str:
                if m.group(1) not in fields:
                    raise IntentError(f"template field {m.group(1)} is absent")
                return fields[m.group(1)]

            return _TEMPLATE_RE.sub(sub, t)

        amount = params.get(self.amount) if self.amount else None
        currency = params.get(self.currency) if self.currency else None
        if (amount is None) != (currency is None):
            raise IntentError("amount and currency must be given together")
        return {
            "capability": self.capability,
            "verb": self.verb,
            "resource": render(self.resource),
            "classification": self.classification,
            "reach": render(self.reach) if self.reach else None,
            "amount": amount,
            "currency": currency,
        }


@dataclass(frozen=True)
class EmailSettings:
    authserv_ids: tuple[str, ...] = ()
    senders: dict[str, str] = field(default_factory=dict)  # address or domain -> queue
    intents: dict[str, IntentSpec] = field(default_factory=dict)
    triage: dict = field(default_factory=lambda: dict(DEFAULT_TRIAGE))
    replay_window_s: int = 86400
    outbound_from: Optional[str] = None
    max_bytes: int = 10_000_000

    def known_sender(self, address: str) -> Optional[str]:
        a = address.lower()
        if a in self.senders:
            return self.senders[a]
        d = sender_domain(a)
        return self.senders.get(d) if d else None


def sender_domain(address: str) -> Optional[str]:
    if not isinstance(address, str) or address.count("@") != 1:
        return None
    d = address.rsplit("@", 1)[1].lower().rstrip(".")
    return d if _DOMAIN_RE.match(d) else None


def _fields_of(t: str) -> set[str]:
    return set(_TEMPLATE_RE.findall(t))


def parse_email_settings(raw: Any, levels: tuple[str, ...], validate_capability, validate_reach) -> EmailSettings:
    """Validate the policy's ``email`` section (called from parse_policy)."""
    raw = raw or {}
    if not isinstance(raw, dict):
        raise MailPolicyError("email must be a mapping")
    allowed = {"authserv_ids", "senders", "intents", "triage", "replay_window_s", "outbound_from", "max_bytes"}
    extra = set(raw) - allowed
    if extra:
        raise MailPolicyError(f"email: unknown keys {sorted(extra)}")
    ids = raw.get("authserv_ids") or []
    if not isinstance(ids, list) or not all(isinstance(i, str) and re.match(r"^[A-Za-z0-9.-]{1,253}$", i) for i in ids):
        raise MailPolicyError("email.authserv_ids must be a list of host names")
    senders_raw = raw.get("senders") or {}
    if not isinstance(senders_raw, dict):
        raise MailPolicyError("email.senders must map an address or domain to a queue name")
    senders: dict[str, str] = {}
    for k, v in senders_raw.items():
        key = str(k).lower()
        if not (sender_domain(key) or _DOMAIN_RE.match(key)) or not isinstance(v, str) or not re.match(r"^[a-z0-9_-]{1,64}$", v):
            raise MailPolicyError(f"email.senders.{k}: needs an address or domain and a queue name")
        senders[key] = v
    window = raw.get("replay_window_s", 86400)
    if not isinstance(window, int) or isinstance(window, bool) or not 60 <= window <= 7 * 86400:
        raise MailPolicyError("email.replay_window_s must be an integer in [60, 604800]")
    max_bytes = raw.get("max_bytes", 10_000_000)
    if not isinstance(max_bytes, int) or isinstance(max_bytes, bool) or not 1024 <= max_bytes <= 50_000_000:
        raise MailPolicyError("email.max_bytes must be an integer in [1024, 50000000]")
    out_from = raw.get("outbound_from")
    if out_from is not None and sender_domain(out_from) is None:
        raise MailPolicyError("email.outbound_from must be an email address")
    triage = dict(DEFAULT_TRIAGE)
    t = raw.get("triage") or {}
    if not isinstance(t, dict) or set(t) - set(DEFAULT_TRIAGE):
        raise MailPolicyError(f"email.triage keys are {sorted(DEFAULT_TRIAGE)}")
    for k, v in t.items():
        if k == "max_summary_chars":
            if not isinstance(v, int) or not 100 <= v <= 10000:
                raise MailPolicyError("email.triage.max_summary_chars must be in [100, 10000]")
        elif not isinstance(v, list) or not all(isinstance(x, str) and x for x in v):
            raise MailPolicyError(f"email.triage.{k} must be a list of strings")
        triage[k] = [x.lower() for x in v] if isinstance(v, list) else v

    intents: dict[str, IntentSpec] = {}
    for name, spec in (raw.get("intents") or {}).items():
        where = f"email.intents.{name}"
        if not isinstance(name, str) or not _INTENT_TYPE_RE.match(name) or len(name) > 64:
            raise MailPolicyError(f"{where}: invalid intent type name")
        if not isinstance(spec, dict):
            raise MailPolicyError(f"{where} must be a mapping")
        extra = set(spec) - {"capability", "verb", "resource", "classification", "reach", "amount", "currency", "params", "description"}
        if extra:
            raise MailPolicyError(f"{where}: unknown keys {sorted(extra)}")
        for req in ("capability", "verb", "resource", "classification"):
            if not isinstance(spec.get(req), str):
                raise MailPolicyError(f"{where}.{req} is required")
        try:
            validate_capability(spec["capability"])
        except Exception as exc:
            raise MailPolicyError(f"{where}.capability: {exc}") from None
        if not re.match(r"^[a-z0-9_][a-z0-9_-]*$", spec["verb"]):
            raise MailPolicyError(f"{where}.verb is invalid")
        if spec["classification"] not in levels:
            raise MailPolicyError(f"{where}.classification is not a known level")
        params: dict[str, ParamSpec] = {}
        for pname, p in (spec.get("params") or {}).items():
            pw = f"{where}.params.{pname}"
            if not re.match(r"^[a-z_][a-z0-9_]{0,31}$", str(pname)) or pname == "sender_domain":
                raise MailPolicyError(f"{pw}: invalid param name")
            if not isinstance(p, dict) or p.get("type") not in PARAM_TYPES or set(p) - {"type", "required", "max_len", "values"}:
                raise MailPolicyError(f"{pw}: needs type in {PARAM_TYPES}")
            values = tuple(p.get("values") or ())
            if p["type"] == "enum" and (not values or not all(isinstance(v, str) and _ID_RE.match(v) for v in values)):
                raise MailPolicyError(f"{pw}: enum needs id-like values")
            max_len = p.get("max_len", 256)
            if not isinstance(max_len, int) or not 1 <= max_len <= 4000:
                raise MailPolicyError(f"{pw}.max_len must be in [1, 4000]")
            params[pname] = ParamSpec(pname, p["type"], bool(p.get("required", True)), max_len, values)
        # Templates may only use values that cannot carry structure.
        safe = {n for n, p in params.items() if p.type in ("id", "enum", "int") and p.required} | {"sender_domain"}
        for tkey in ("resource", "reach"):
            t = spec.get(tkey)
            if t is None:
                continue
            if not isinstance(t, str) or len(t) > 300:
                raise MailPolicyError(f"{where}.{tkey} must be a string")
            bad = _fields_of(t) - safe
            if bad:
                raise MailPolicyError(f"{where}.{tkey}: template fields {sorted(bad)} must be required id/enum/int params or sender_domain")
        if spec.get("reach") is not None and not _fields_of(spec["reach"]):
            try:
                validate_reach(spec["reach"])
            except Exception as exc:
                raise MailPolicyError(f"{where}.reach: {exc}") from None
        amount, currency = spec.get("amount"), spec.get("currency")
        if (amount is None) != (currency is None):
            raise MailPolicyError(f"{where}: amount and currency go together")
        if amount is not None and (params.get(amount) is None or params[amount].type != "decimal"):
            raise MailPolicyError(f"{where}.amount must name a decimal param")
        if currency is not None and (params.get(currency) is None or params[currency].type != "currency"):
            raise MailPolicyError(f"{where}.currency must name a currency param")
        intents[name] = IntentSpec(
            name, spec["capability"], spec["verb"], spec["resource"], spec["classification"], spec.get("reach"), amount, currency, params, str(spec.get("description", ""))[:300]
        )
    return EmailSettings(tuple(ids), senders, intents, triage, window, out_from, max_bytes)
