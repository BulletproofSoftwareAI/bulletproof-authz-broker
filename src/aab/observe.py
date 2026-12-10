"""Observe -> propose -> enforce (PRD §5.3, F0.9).

The broker records an observe-mode agent's real activity; this module turns
that corpus into a *proposed* baseline grant: every capability/verb it was
seen using, the highest classification it touched, every reach it used, and a
daily budget at the highest daily spend seen. Nothing is applied
automatically: a human reviews the proposal and applies it (``aab propose
--apply``), which writes the grant into the single policy file, switches the
class to ``enforce`` and bumps ``policy_version``.

Excluded from the corpus: hard denials (unverified identity, unbound class,
frozen, forged chains), because those are not the agent's legitimate
behaviour and must never be laundered into a grant.
"""

from __future__ import annotations

import copy
from collections import defaultdict
from datetime import datetime, timezone
from decimal import Decimal
from typing import Iterable

from .canonical import digest
from .policy import DEFAULT_LEVELS, Policy, _jsonable

HARD_REASONS = {"identity not verified", "identity not bound to agent class", "frozen", "delegation chain invalid"}


def propose_grant(records: Iterable[dict], agent_class: str, policy: Policy) -> dict:
    caps: dict[str, set[str]] = defaultdict(set)
    reach: set[str] = set()
    top_rank = -1
    daily: dict[tuple[str, str], Decimal] = defaultdict(Decimal)
    n = 0
    would_deny = 0
    first = last = None
    for rec in records:
        if rec.get("kind") != "decision" or (rec.get("principal") or {}).get("agent_class") != agent_class:
            continue
        if rec.get("reason") in HARD_REASONS or rec.get("decision") != "allow":
            continue
        n += 1
        first = first or rec.get("ts")
        last = rec.get("ts")
        if rec.get("would_be") not in (None, "allow"):
            would_deny += 1
        a = rec.get("action") or {}
        caps[a.get("capability", "")].add(a.get("verb", ""))
        cls = (rec.get("resource") or {}).get("classification")
        if cls in policy.levels:
            top_rank = max(top_rank, policy.rank(cls))
        ctx = rec.get("context") or {}
        if ctx.get("reach"):
            reach.add(ctx["reach"])
        if ctx.get("amount") and ctx.get("currency"):
            daily[(ctx["currency"], str(rec.get("ts", ""))[:10])] += Decimal(ctx["amount"])

    grant: dict = {
        "capabilities": {c: sorted(v) for c, v in sorted(caps.items()) if c},
        "ceiling": policy.levels[top_rank] if top_rank >= 0 else policy.levels[0],
        "reach": sorted(reach),
    }
    if daily:
        by_cur: dict[str, Decimal] = defaultdict(Decimal)
        for (cur, _day), total in daily.items():
            by_cur[cur] = max(by_cur[cur], total)
        cur, peak = max(by_cur.items(), key=lambda kv: kv[1])
        grant["budget"] = {"limit": str(peak), "currency": cur, "period": "day"}
    return {
        "agent_class": agent_class,
        "observed_actions": n,
        "would_have_been_denied_or_escalated": would_deny,
        "window": {"first": first, "last": last},
        "proposed_grant": grant,
    }


def merge_grant(existing: dict | None, proposed: dict, levels: Iterable[str]) -> dict:
    """The grant to enforce: the existing grant widened only by what was observed.

    Capabilities (verbs per capability) and reach are unions; the ceiling is
    the higher of the two. Every safeguard already in the grant is kept as is:
    time windows, escalation rules, tainted-content escalation and the budget
    (the proposed budget is used only when there is none).
    """
    levels = list(levels)
    out = copy.deepcopy(existing) if existing else {}
    caps = out.get("capabilities") or {}
    for cap, verbs in (proposed.get("capabilities") or {}).items():
        have = list(caps.get(cap) or [])
        caps[cap] = have + sorted(set(verbs) - set(have))
    out["capabilities"] = caps
    reach = list(out.get("reach") or [])
    out["reach"] = reach + [r for r in proposed.get("reach") or [] if r not in reach]
    ceilings = [c for c in (out.get("ceiling"), proposed.get("ceiling")) if c in levels]
    if ceilings:
        out["ceiling"] = max(ceilings, key=levels.index)
    if out.get("budget") is None and proposed.get("budget") is not None:
        out["budget"] = copy.deepcopy(proposed["budget"])
    return out


def apply_proposal(doc: dict, agent_class: str, grant: dict, new_version: str | None = None) -> dict:
    """A copy of the policy document with the proposed ``grant`` merged in and the class set to enforce."""
    out = copy.deepcopy(doc)
    agent = out["agents"][agent_class]
    agent["grant"] = merge_grant(agent.get("grant"), grant, out.get("classification_levels") or DEFAULT_LEVELS)
    agent["mode"] = "enforce"
    out["policy_version"] = new_version or next_version(str(doc.get("policy_version", "")))
    return out


def proposal_digest(result: dict) -> str:
    """What an operator reviews and approves: the digest of the grant that would be enforced."""
    return digest(_jsonable(result))


class EnrollError(ValueError):
    """An enrollment the policy must refuse (never echoes the input)."""


def enroll_agent(doc: dict, agent_class: str, identities: Iterable[str], description: str = "", new_version: str | None = None) -> dict:
    """A copy of the policy document with ``agent_class`` enrolled.

    A new class starts in observe mode with no grant; for a class that is
    already enrolled, the identities are added to its bindings. An identity
    already bound to another class is refused: otherwise an enforced agent
    could name a new observe-mode class and escape its grant.
    """
    out = copy.deepcopy(doc)
    agents = out.get("agents") or {}
    out["agents"] = agents
    identities = list(identities)
    for other, entry in agents.items():
        if other != agent_class and set(identities) & set((entry or {}).get("identities") or []):
            raise EnrollError("identity is already bound to another agent class")
    if agent_class in agents:
        entry = agents[agent_class]
        for i in identities:
            if i not in entry["identities"]:
                entry["identities"].append(i)
    else:
        agents[agent_class] = {"mode": "observe", "identities": list(identities)}
        if description:
            agents[agent_class]["description"] = description
    out["policy_version"] = new_version or next_version(str(doc.get("policy_version", "")))
    return out


def next_version(current: str) -> str:
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    if current.startswith(today + "."):
        try:
            return f"{today}.{int(current.split('.', 1)[1]) + 1}"
        except ValueError:
            pass
    return f"{today}.1"
