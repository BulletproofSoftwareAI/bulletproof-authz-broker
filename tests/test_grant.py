"""Grant algebra: patterns, and intersection == pointwise evaluation (App. A.2)."""

import itertools
import random
from datetime import datetime, timedelta, timezone
from decimal import Decimal

import pytest

from aab.grant import (
    Budget,
    Grant,
    TimeWindow,
    caps_allow,
    caps_intersect,
    capability_matches,
    parse_weekly,
    reach_intersect,
    reach_matches,
)

LEVELS = ("public", "internal", "confidential", "restricted")


def test_capability_patterns():
    assert capability_matches("db.write", "db.write")
    assert capability_matches("db.*", "db.write")
    assert capability_matches("db.*", "db.write.bulk")
    assert not capability_matches("db.*", "db")
    assert not capability_matches("db.*", "dbx.write")
    assert not capability_matches("db.write", "db.write2")


def test_reach_patterns():
    assert reach_matches("internal", "internal")
    assert reach_matches("web:*.example.com", "web:a.example.com")
    assert reach_matches("web:*.example.com", "web:a.b.example.com")
    assert not reach_matches("web:*.example.com", "web:example.com")
    assert not reach_matches("web:*.example.com", "web:evilexample.com")
    assert not reach_matches("web:*.example.com", "email:a.example.com")
    assert not reach_matches("internal", "internal2")


CAP_PATTERNS = ["db.*", "db.read", "db.write", "db.write.*", "db.write.bulk", "mail.send", "mail.*"]
CAP_VALUES = ["db.read", "db.write", "db.write.bulk", "db.x", "mail.send", "mail.read", "other"]
VERBS = ["get", "update", "delete"]
REACH_PATTERNS = ["internal", "web:*.example.com", "web:*.a.example.com", "web:a.example.com", "web:b.example.com", "email:*.example.com"]
REACH_VALUES = ["internal", "web:a.example.com", "web:x.a.example.com", "web:b.example.com", "web:example.com", "email:z.example.com", "partner"]


def _random_caps(rng):
    out = {}
    for p in rng.sample(CAP_PATTERNS, rng.randint(0, 4)):
        out[p] = frozenset(["*"]) if rng.random() < 0.3 else frozenset(rng.sample(VERBS, rng.randint(1, 3)))
    return out


def test_capability_intersection_matches_pointwise():
    rng = random.Random(7)
    for _ in range(500):
        a, b = _random_caps(rng), _random_caps(rng)
        inter = caps_intersect(a, b)
        for cap, verb in itertools.product(CAP_VALUES, VERBS):
            assert caps_allow(inter, cap, verb) == (caps_allow(a, cap, verb) and caps_allow(b, cap, verb)), (a, b, cap, verb)


def test_reach_intersection_matches_pointwise():
    rng = random.Random(11)
    for _ in range(500):
        a = frozenset(rng.sample(REACH_PATTERNS, rng.randint(0, 4)))
        b = frozenset(rng.sample(REACH_PATTERNS, rng.randint(0, 4)))
        inter = reach_intersect(a, b)
        for v in REACH_VALUES:
            want = any(reach_matches(p, v) for p in a) and any(reach_matches(p, v) for p in b)
            assert any(reach_matches(p, v) for p in inter) == want, (a, b, v)


def test_time_intersection_matches_pointwise():
    rng = random.Random(3)
    base = datetime(2026, 12, 7, tzinfo=timezone.utc)  # a Monday
    days = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"]
    for _ in range(200):
        def rand_window():
            s = rng.randint(0, 22)
            e = rng.randint(s + 1, 24)
            return TimeWindow(
                base + timedelta(hours=rng.randint(0, 48)) if rng.random() < 0.5 else None,
                base + timedelta(hours=rng.randint(60, 200)) if rng.random() < 0.5 else None,
                parse_weekly([{"days": rng.sample(days, rng.randint(1, 7)), "hours": f"{s:02d}:00-{e:02d}:00"}]),
            )

        a, b = rand_window(), rand_window()
        inter = a.intersect(b)
        for h in range(0, 24 * 10, 3):
            t = base + timedelta(hours=h, minutes=17)
            assert inter.allows(t) == (a.allows(t) and b.allows(t))


def test_grant_intersection_lower_ceiling_and_budget_wins():
    a = Grant({"db.*": frozenset(["*"])}, "confidential", frozenset(["internal"]), budget=Budget(Decimal("100"), "USD"))
    b = Grant({"db.read": frozenset(["get"])}, "internal", frozenset(["internal", "partner"]), budget=Budget(Decimal("40"), "USD"))
    g = a.intersect(b, LEVELS)
    assert g.ceiling == "internal"
    assert g.capabilities == {"db.read": frozenset(["get"])}
    assert g.reach == frozenset(["internal"])
    assert g.budget.limit == Decimal("40")
    # No budget means no spend authority: it absorbs.
    assert a.intersect(Grant(budget=None), LEVELS).budget is None


def test_weekly_window_rejects_overnight_wrap():
    with pytest.raises(ValueError):
        parse_weekly([{"days": ["mon"], "hours": "22:00-02:00"}])
