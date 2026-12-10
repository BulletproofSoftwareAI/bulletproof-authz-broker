"""The four-axis grant (+ spend) and its intersection algebra (PRD §5.2, App. A.2).

A grant bounds an agent on:

* **capability** — which actions (capability pattern -> allowed verbs);
* **classification ceiling** — the most sensitive data class it may touch;
* **reach** — which scopes/endpoints it may act on (``internal``,
  ``web:*.example.com``, ``email:example.com`` …);
* **time** — an absolute validity window plus optional weekly windows (UTC);
* **spend** (optional fifth axis) — a budget per period.

Delegation: ``effective(child) = declared(child) ∩ effective(parent)``.
:meth:`Grant.intersect` computes that explicitly (for records and display);
the decision engine evaluates every grant in the chain at the decision point,
which is the same set: a request is inside an intersection exactly when it is
inside every operand. ``tests/test_grant.py`` asserts the two agree.

Patterns
--------
Capability: ``db.write`` (exact) or ``db.*`` (any capability under ``db.``,
not ``db`` itself). A bare ``*`` is refused at policy load: deny by default
means every authority is named.

Reach: ``label`` (exact) or ``scheme:host`` where host may start with ``*.``
(any subdomain, not the apex). Hosts compare case-insensitively.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from decimal import Decimal
from typing import Iterable, Optional

WILDCARD_VERB = "*"
MINUTES_PER_WEEK = 7 * 24 * 60
DAY_NAMES = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")

_CAP_RE = re.compile(r"^[a-z0-9_][a-z0-9_-]*(\.[a-z0-9_][a-z0-9_-]*)*(\.\*)?\Z")
_VERB_RE = re.compile(r"^(\*|[a-z0-9_][a-z0-9_-]{0,63})\Z")
_REACH_LABEL_RE = re.compile(r"^[a-z0-9_][a-z0-9_.-]{0,127}\Z")
_HOST_RE = re.compile(r"^(\*\.)?([a-z0-9_]([a-z0-9_-]{0,62})?)(\.[a-z0-9_]([a-z0-9_-]{0,62})?)*\Z")


class GrantError(ValueError):
    """An invalid grant definition."""


# --- capability patterns ----------------------------------------------------

def validate_capability_pattern(pattern: str) -> str:
    if not isinstance(pattern, str) or not _CAP_RE.match(pattern) or len(pattern) > 200:
        raise GrantError(f"invalid capability pattern {pattern!r}")
    return pattern


def validate_capability(name: str) -> bool:
    return isinstance(name, str) and len(name) <= 200 and bool(_CAP_RE.match(name)) and not name.endswith(".*")


def capability_matches(pattern: str, capability: str) -> bool:
    if pattern.endswith(".*"):
        return capability.startswith(pattern[:-1]) and len(capability) > len(pattern) - 1
    return pattern == capability


def _cap_pattern_intersect(a: str, b: str) -> Optional[str]:
    """The narrower of two capability patterns, or None if they share nothing."""
    if a == b:
        return a
    wa, wb = a.endswith(".*"), b.endswith(".*")
    if not wa and not wb:
        return None
    if wa and not wb:
        return b if capability_matches(a, b) else None
    if wb and not wa:
        return a if capability_matches(b, a) else None
    # Both wildcards: "x.y.*" lies inside "x.*".
    pa, pb = a[:-1], b[:-1]  # "x." / "x.y."
    if pb.startswith(pa):
        return b
    if pa.startswith(pb):
        return a
    return None


def _verbs_intersect(a: frozenset[str], b: frozenset[str]) -> frozenset[str]:
    if WILDCARD_VERB in a:
        return b
    if WILDCARD_VERB in b:
        return a
    return a & b


def _verbs_allow(verbs: frozenset[str], verb: str) -> bool:
    return WILDCARD_VERB in verbs or verb in verbs


CapabilitySet = dict  # pattern -> frozenset[verb]


def caps_allow(caps: dict[str, frozenset[str]], capability: str, verb: str) -> bool:
    return any(capability_matches(p, capability) and _verbs_allow(v, verb) for p, v in caps.items())


def caps_intersect(a: dict[str, frozenset[str]], b: dict[str, frozenset[str]]) -> dict[str, frozenset[str]]:
    out: dict[str, frozenset[str]] = {}
    for pa, va in a.items():
        for pb, vb in b.items():
            p = _cap_pattern_intersect(pa, pb)
            if p is None:
                continue
            verbs = _verbs_intersect(va, vb)
            if not verbs:
                continue
            out[p] = out.get(p, frozenset()) | verbs
    return out


# --- reach patterns ---------------------------------------------------------

def validate_reach_pattern(pattern: str) -> str:
    if not isinstance(pattern, str) or len(pattern) > 300:
        raise GrantError(f"invalid reach pattern {pattern!r}")
    pattern = pattern.strip().lower()
    if ":" in pattern:
        scheme, host = pattern.split(":", 1)
        if not _REACH_LABEL_RE.match(scheme) or not _HOST_RE.match(host):
            raise GrantError(f"invalid reach pattern {pattern!r}")
    elif not _REACH_LABEL_RE.match(pattern) or "*" in pattern:
        raise GrantError(f"invalid reach pattern {pattern!r}")
    return pattern


def normalize_reach(value: str) -> Optional[str]:
    """Normalize a requested reach value; None if it is malformed or a pattern."""
    if not isinstance(value, str) or "*" in value:
        return None
    try:
        return validate_reach_pattern(value)
    except GrantError:
        return None


def reach_matches(pattern: str, value: str) -> bool:
    if pattern == value:
        return True
    if ":" not in pattern or ":" not in value:
        return False
    ps, ph = pattern.split(":", 1)
    vs, vh = value.split(":", 1)
    if ps != vs or not ph.startswith("*."):
        return False
    suffix = ph[1:]  # ".example.com"
    return vh.endswith(suffix) and len(vh) > len(suffix)


def _is_wild(pattern: str) -> bool:
    return ":" in pattern and pattern.split(":", 1)[1].startswith("*.")


def _reach_pattern_intersect(a: str, b: str) -> Optional[str]:
    """The narrower of two reach patterns, or None if they share nothing."""
    if a == b:
        return a
    wa, wb = _is_wild(a), _is_wild(b)
    if not wa and not wb:
        return None
    if wa and not wb:
        return b if reach_matches(a, b) else None
    if wb and not wa:
        return a if reach_matches(b, a) else None
    if _wild_contains(a, b):
        return b
    if _wild_contains(b, a):
        return a
    return None


def _wild_contains(outer: str, inner: str) -> bool:
    """True if wildcard ``outer`` covers every value wildcard ``inner`` covers."""
    os_, oh = outer.split(":", 1)
    is_, ih = inner.split(":", 1)
    if os_ != is_:
        return False
    return ih[1:].endswith(oh[1:])


def reach_intersect(a: frozenset[str], b: frozenset[str]) -> frozenset[str]:
    out = set()
    for pa in a:
        for pb in b:
            p = _reach_pattern_intersect(pa, pb)
            if p is not None:
                out.add(p)
    return frozenset(out)


# --- time -------------------------------------------------------------------

def _parse_hhmm(text: str) -> int:
    m = re.fullmatch(r"(\d{2}):(\d{2})", text.strip())
    if not m:
        raise GrantError(f"invalid time {text!r}; use HH:MM")
    h, mi = int(m.group(1)), int(m.group(2))
    if mi > 59 or h > 24 or (h == 24 and mi != 0):
        raise GrantError(f"invalid time {text!r}")
    return h * 60 + mi


def parse_weekly(windows: Iterable[dict]) -> tuple[tuple[int, int], ...]:
    """``[{days: [mon, tue], hours: "08:00-18:00"}]`` -> minute-of-week intervals (UTC)."""
    out: list[tuple[int, int]] = []
    for w in windows:
        if not isinstance(w, dict) or set(w) - {"days", "hours"}:
            raise GrantError("each time window is {days: [...], hours: 'HH:MM-HH:MM'}")
        days = w.get("days", list(DAY_NAMES))
        if not isinstance(days, list) or not days:
            raise GrantError("window days must be a non-empty list")
        hours = w.get("hours", "00:00-24:00")
        if not isinstance(hours, str) or "-" not in hours:
            raise GrantError("window hours must be 'HH:MM-HH:MM'")
        s_txt, e_txt = hours.split("-", 1)
        start, end = _parse_hhmm(s_txt), _parse_hhmm(e_txt)
        if start >= end:
            raise GrantError(f"window {hours!r} must have start < end (no overnight wrap; split it in two)")
        for d in days:
            if d not in DAY_NAMES:
                raise GrantError(f"unknown day {d!r}; use {', '.join(DAY_NAMES)}")
            base = DAY_NAMES.index(d) * 1440
            out.append((base + start, base + end))
    return _normalize_intervals(out)


def _normalize_intervals(items: Iterable[tuple[int, int]]) -> tuple[tuple[int, int], ...]:
    merged: list[list[int]] = []
    for s, e in sorted(items):
        if merged and s <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], e)
        else:
            merged.append([s, e])
    return tuple((s, e) for s, e in merged)


ALWAYS = ((0, MINUTES_PER_WEEK),)


def _intervals_intersect(a, b) -> tuple[tuple[int, int], ...]:
    out = []
    for s1, e1 in a:
        for s2, e2 in b:
            s, e = max(s1, s2), min(e1, e2)
            if s < e:
                out.append((s, e))
    return _normalize_intervals(out)


def minute_of_week(t: datetime) -> int:
    t = t.astimezone(timezone.utc)
    return t.weekday() * 1440 + t.hour * 60 + t.minute


@dataclass(frozen=True)
class TimeWindow:
    not_before: Optional[datetime] = None
    not_after: Optional[datetime] = None
    weekly: tuple[tuple[int, int], ...] = ALWAYS

    def allows(self, t: datetime) -> bool:
        if self.not_before is not None and t < self.not_before:
            return False
        if self.not_after is not None and t >= self.not_after:
            return False
        m = minute_of_week(t)
        return any(s <= m < e for s, e in self.weekly)

    def intersect(self, other: "TimeWindow") -> "TimeWindow":
        nb = max((x for x in (self.not_before, other.not_before) if x is not None), default=None)
        na = min((x for x in (self.not_after, other.not_after) if x is not None), default=None)
        return TimeWindow(nb, na, _intervals_intersect(self.weekly, other.weekly))

    def to_dict(self) -> dict:
        return {
            "not_before": self.not_before.isoformat() if self.not_before else None,
            "not_after": self.not_after.isoformat() if self.not_after else None,
            "weekly_minutes": [list(i) for i in self.weekly],
        }


# --- spend ------------------------------------------------------------------

PERIODS = ("day", "month", "total")


@dataclass(frozen=True)
class Budget:
    limit: Decimal
    currency: str
    period: str = "day"

    def to_dict(self) -> dict:
        return {"limit": str(self.limit), "currency": self.currency, "period": self.period}


def period_key(period: str, t: datetime) -> str:
    t = t.astimezone(timezone.utc)
    if period == "day":
        return t.strftime("%Y-%m-%d")
    if period == "month":
        return t.strftime("%Y-%m")
    return "total"


# --- the grant --------------------------------------------------------------

@dataclass(frozen=True)
class Grant:
    """One agent's authority on every axis. Immutable."""

    capabilities: dict = field(default_factory=dict)  # pattern -> frozenset[verb]
    ceiling: Optional[str] = None  # classification label; None means nothing
    reach: frozenset = frozenset()
    time: TimeWindow = TimeWindow()
    budget: Optional[Budget] = None
    escalate_capabilities: dict = field(default_factory=dict)
    escalate_above: Optional[Decimal] = None
    tainted_escalate: frozenset = frozenset()  # capability patterns

    def intersect(self, other: "Grant", levels: tuple[str, ...]) -> "Grant":
        """``self ∩ other`` on every axis (App. A.2)."""
        if self.ceiling is None or other.ceiling is None:
            ceiling = None
        else:
            ceiling = levels[min(levels.index(self.ceiling), levels.index(other.ceiling))]
        # No budget means no authority to spend, so it absorbs: None ∩ X = None.
        if self.budget is None or other.budget is None:
            budget = None
        elif (self.budget.currency, self.budget.period) == (other.budget.currency, other.budget.period):
            budget = self.budget if self.budget.limit <= other.budget.limit else other.budget
        else:
            # Budgets in different currencies or periods do not reduce to one
            # number; the engine enforces each pointwise. Record the child's.
            budget = self.budget
        ea = [x for x in (self.escalate_above, other.escalate_above) if x is not None]
        return Grant(
            capabilities=caps_intersect(self.capabilities, other.capabilities),
            ceiling=ceiling,
            reach=reach_intersect(self.reach, other.reach),
            time=self.time.intersect(other.time),
            budget=budget,
            escalate_capabilities=caps_intersect(
                {**self.capabilities, **self.escalate_capabilities},
                {**other.capabilities, **other.escalate_capabilities},
            ),
            escalate_above=min(ea) if ea else None,
            tainted_escalate=self.tainted_escalate | other.tainted_escalate,
        )

    def to_dict(self) -> dict:
        return {
            "capabilities": {k: sorted(v) for k, v in sorted(self.capabilities.items())},
            "ceiling": self.ceiling,
            "reach": sorted(self.reach),
            "time": self.time.to_dict(),
            "budget": self.budget.to_dict() if self.budget else None,
            "escalate_capabilities": {k: sorted(v) for k, v in sorted(self.escalate_capabilities.items())},
            "escalate_above": str(self.escalate_above) if self.escalate_above is not None else None,
            "tainted_escalate": sorted(self.tainted_escalate),
        }


EMPTY_GRANT = Grant()


def with_time(grant: Grant, window: TimeWindow) -> Grant:
    return replace(grant, time=window)
