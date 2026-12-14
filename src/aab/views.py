"""Read models for the console: policy, stats, spend, freezes, enforcement points.

Every function here only reads (the active policy, the ledger, the engine's
state) and returns JSON-ready dicts. Nothing returned here may carry a token,
a key or a credential value: credential ``ref`` strings (``vault://…``) are
references, not secrets.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from decimal import Decimal
from typing import Iterable, Optional

from .attribution import unverified_label
from .engine import REASONS
from .grant import period_key
from .policy import Policy, _jsonable

_REASON_KEYS = {text: key for key, text in REASONS.items()}


def _iso(t: datetime) -> str:
    return t.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + f"{t.microsecond // 1000:03d}Z"


def policy_view(policy: Policy) -> dict:
    raw = _jsonable(policy.raw)
    raw_agents = raw.get("agents") or {}
    agents = {}
    for cls, a in policy.agents.items():
        ra = raw_agents.get(cls) or {}
        g = a.grant
        rg = ra.get("grant") or {}
        agents[cls] = {
            "description": a.description,
            "mode": a.mode,
            "identities": list(ra.get("identities") or sorted(a.identities)),
            "versions": list(ra.get("versions") or []),
            "grant": {
                "capabilities": {c: sorted(v) for c, v in sorted(g.capabilities.items())},
                "ceiling": g.ceiling,
                "reach": list(rg.get("reach") or []),
                "time": rg.get("time"),
                "budget": g.budget.to_dict() if g.budget else None,
                "escalate": {
                    "above_amount": str(g.escalate_above) if g.escalate_above is not None else None,
                    "capabilities": {c: sorted(v) for c, v in sorted(g.escalate_capabilities.items())},
                },
                "tainted_escalate": sorted(g.tainted_escalate),
            },
            "credentials": {c: {"ref": m.ref, "ttl_s": m.ttl_s, "inject": m.inject} for c, m in sorted(a.credentials.items())},
        }
    fed = raw.get("federation") or {}
    peers = {
        name: {"node_id": p.get("node_id"), "endpoint": p.get("endpoint"), "trust": p.get("trust"), "ceiling": p.get("ceiling")}
        for name, p in (fed.get("peers") or {}).items()
        if isinstance(p, dict)
    }
    return {
        "policy_version": policy.version,
        "classification_levels": list(policy.levels),
        "decisions": {"ttl_s": policy.decision_ttl_s, "approval_ttl_s": policy.approval_ttl_s},
        "delegation": {
            "capabilities": sorted(policy.delegation_capabilities),
            "max_age_s": policy.delegation_max_age_s,
            "max_depth": policy.delegation_max_depth,
        },
        "agents": agents,
        "federation": {"peers": peers, "publish": fed.get("publish") or {}, "min_reputation": fed.get("min_reputation")},
    }


def _hour_floor(t: datetime) -> datetime:
    return t.astimezone(timezone.utc).replace(minute=0, second=0, microsecond=0)


def deny_key(failed_axis: str | None, reason: str | None) -> str:
    """Why a decision was denied: the failed grant axis, else the reason's key."""
    if failed_axis:
        return failed_axis
    return _REASON_KEYS.get(reason or "", "other")


def stats_view(counts: Iterable[tuple], now: datetime, hours: int) -> dict:
    """Counts per UTC hour for the last ``hours`` hours (current hour included).

    ``counts`` are :meth:`aab.ledger.Ledger.decision_counts` rows, so nothing
    here holds more than one row per (hour, outcome, class, axis, reason).
    """
    first = _hour_floor(now) - timedelta(hours=hours - 1)
    buckets = [
        {"hour": (first + timedelta(hours=i)).strftime("%Y-%m-%dT%H:00:00Z"), "allow": 0, "deny": 0, "escalate": 0, "would_deny": 0}
        for i in range(hours)
    ]
    index = {b["hour"]: b for b in buckets}
    totals = {"allow": 0, "deny": 0, "escalate": 0, "would_deny": 0}
    deny_by: dict[str, int] = {}
    by_class: dict[str, dict[str, int]] = {}
    for hour, outcome, cls, failed_axis, reason, would_be, attributable, n in counts:
        if outcome not in ("allow", "deny", "escalate"):
            continue
        b = index.get(f"{hour}:00:00Z")
        if b is None:
            continue
        b[outcome] += n
        totals[outcome] += n
        if outcome == "allow" and would_be == "deny":
            b["would_deny"] += n
            totals["would_deny"] += n
        if outcome == "deny":
            k = deny_key(failed_axis, reason)
            deny_by[k] = deny_by.get(k, 0) + n
        # A class the caller only claimed is filed apart from the real one (aab.attribution).
        label = (cls or "unknown") if attributable else unverified_label(cls or "unknown")
        c = by_class.setdefault(label, {"allow": 0, "deny": 0, "escalate": 0})
        c[outcome] += n
    return {
        "window_hours": hours,
        "since": first.strftime("%Y-%m-%dT%H:00:00Z"),
        "buckets": buckets,
        "totals": totals,
        "deny_by": dict(sorted(deny_by.items(), key=lambda kv: (-kv[1], kv[0]))),
        "by_class": dict(sorted(by_class.items())),
    }


def window_start(now: datetime, hours: int) -> str:
    """The ISO timestamp the ledger query for :func:`stats_view` starts at."""
    return _iso(_hour_floor(now) - timedelta(hours=hours - 1))


def spend_view(policy: Policy, spend: dict, now: datetime) -> dict:
    """Spend per class and currency: today, this month, and the budget if any."""
    day, month = f"day:{period_key('day', now)}", f"month:{period_key('month', now)}"
    seen: dict[str, set[str]] = {}
    for subject, currency, _pk in spend:
        seen.setdefault(subject, set()).add(currency)
    for cls, a in policy.agents.items():
        if a.grant.budget:
            seen.setdefault(cls, set()).add(a.grant.budget.currency)
    classes: dict[str, list] = {}
    for cls in sorted(seen):
        a = policy.agent(cls)
        budget = a.grant.budget if a else None
        rows = []
        for cur in sorted(seen[cls]):
            mine = budget if budget and budget.currency == cur else None
            rows.append(
                {
                    "currency": cur,
                    "period": mine.period if mine else None,
                    "limit": str(mine.limit) if mine else None,
                    "spent_day": str(spend.get((cls, cur, day), Decimal(0))),
                    "spent_month": str(spend.get((cls, cur, month), Decimal(0))),
                }
            )
        classes[cls] = rows
    return {"classes": classes}


def freezes_view(control_records: Iterable[dict], frozen_classes: set[str], frozen_instances: set[str]) -> dict:
    """The current freezes, each with the latest freeze record's reason, actor and time."""
    latest: dict[tuple[str, str], dict] = {}
    for rec in control_records:
        if (rec.get("action") or {}).get("capability") != "aab.freeze":
            continue
        t = rec.get("target") or {}
        key = ("agent_instance", t["agent_instance"]) if t.get("agent_instance") else ("agent_class", t.get("agent_class"))
        if key[1]:
            latest[key] = rec

    def row(field: str, name: str) -> dict:
        rec = latest.get((field, name)) or {}
        return {field: name, "reason": rec.get("reason", ""), "by": rec.get("human_actor"), "at": rec.get("ts")}

    return {
        "classes": [row("agent_class", c) for c in sorted(frozen_classes)],
        "instances": [row("agent_instance", i) for i in sorted(frozen_instances)],
    }


def peps_view(pep_token_names: Iterable[str], decisions: Iterable[tuple], outages: Iterable[tuple]) -> dict:
    """Per enforcement point, from :meth:`aab.ledger.Ledger.pep_counts` (the last 24 hours)."""
    peps: dict[str, dict] = {}

    def entry(name: str) -> dict:
        return peps.setdefault(name, {"name": name, "last_decision_at": None, "decisions_24h": 0, "outages_24h": 0})

    for n in pep_token_names:
        entry(n)
    for name, n, last in decisions:
        if name:
            e = entry(name)
            e["decisions_24h"], e["last_decision_at"] = n, last
    for name, n in outages:
        if name:
            entry(name)["outages_24h"] = n
    return {"peps": [peps[n] for n in sorted(peps)]}


def tokens_view(
    entries: Iterable,
    last_used: dict[str, str],
    *,
    revoked: Optional[dict[str, dict]] = None,
    now: Optional[datetime] = None,
    freezes: Optional[dict] = None,
) -> dict:
    """API tokens: names, roles, expiry, revocation and last use; never a hash or any part of one.

    ``last_used_at`` is kept in memory and starts empty when the node starts. ``freezes`` (from
    :func:`freezes_view`) adds, to each responder token, the current freezes it placed.
    """
    revoked = revoked or {}
    mine: dict[str, list] = {}
    for kind, field in (("classes", "agent_class"), ("instances", "agent_instance")):
        for f in (freezes or {}).get(kind, []):
            if f.get("by"):
                mine.setdefault(f["by"], []).append({field: f[field], "reason": f.get("reason", ""), "at": f.get("at")})
    rows = []
    for e in entries:
        exp = getattr(e, "expires_at", None)
        rev = revoked.get(e.fingerprint)
        row = {
            "name": e.name,
            "roles": sorted(e.roles),
            "machine": not (set(e.roles) & {"operator", "approver", "auditor"}),
            "expires_at": exp.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if exp else None,
            "expired": bool(exp and now and now >= exp),
            "revoked": rev is not None,
            "revoked_at": rev.get("at") if rev else None,
            "revoked_by": rev.get("by") if rev else None,
            "last_used_at": last_used.get(e.name),
        }
        if freezes is not None and "responder" in e.roles:
            row["freezes"] = mine.get(e.name, [])
        rows.append(row)
    return {"tokens": rows}
