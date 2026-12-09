"""F0.9 observe mode records without blocking and proposes a baseline; F0.11 onboarding."""

from decimal import Decimal

import yaml

from aab.observe import apply_proposal, propose_grant
from aab.policy import load_policy
from helpers import PEP, Agent, make_plane


def test_observe_propose_enforce(tmp_path):
    a = Agent("research-agent")
    doc = {"policy_version": "2026-01-01.1", "agents": {"research-agent": {"identities": [a.did]}}}  # enrolled, no grant
    plane = make_plane(tmp_path, doc)
    assert plane.policy.agent("research-agent").mode == "observe"

    actions = [
        dict(capability="db.read", verb="get", classification="internal", reach="internal"),
        dict(capability="db.read", verb="list", classification="public", reach="internal"),
        dict(capability="tickets.create", verb="create", classification="confidential", reach="web:jira.example.com"),
        dict(capability="pay.send", verb="create", classification="internal", reach="internal", amount=Decimal("12.50"), currency="USD"),
    ]
    for kw in actions:
        r = plane.decide(a.request(**kw), PEP)
        assert r["decision"] == "allow" and r["would_be"] == "deny"  # recorded, nothing blocked

    proposal = propose_grant(plane.ledger.iter_all(), "research-agent", plane.policy)
    g = proposal["proposed_grant"]
    assert g["capabilities"] == {"db.read": ["get", "list"], "pay.send": ["create"], "tickets.create": ["create"]}
    assert g["ceiling"] == "confidential"
    assert g["reach"] == ["internal", "web:jira.example.com"]
    assert g["budget"] == {"limit": "12.50", "currency": "USD", "period": "day"}
    assert proposal["observed_actions"] == 4

    new_doc = apply_proposal(yaml.safe_load(plane.policy_path.read_text()), "research-agent", g)
    plane.policy_path.write_text(yaml.safe_dump(new_doc))
    plane.reload_policy("alice")
    assert plane.policy.agent("research-agent").mode == "enforce"
    assert plane.policy.version != "2026-01-01.1"
    for kw in actions[:3]:
        assert plane.decide(a.request(**kw), PEP)["decision"] == "allow"
    # Spend observed today already counts: the proposed daily budget is used up.
    assert plane.decide(a.request(**actions[3]), PEP)["failed_axis"] == "spend"
    assert plane.decide(a.request(capability="db.drop", verb="drop"), PEP)["decision"] == "deny"


def test_hard_denials_never_become_grants(tmp_path):
    a = Agent("research-agent")
    plane = make_plane(tmp_path, {"policy_version": "v", "agents": {"research-agent": {"identities": [a.did]}}})
    req = a.request(capability="admin.everything", verb="do")
    req.principal.identity.proof = Agent("x").proof()
    plane.decide(req, PEP)
    g = propose_grant(plane.ledger.iter_all(), "research-agent", plane.policy)["proposed_grant"]
    assert "admin.everything" not in g["capabilities"]


def test_policy_activation_recorded(tmp_path):
    a = Agent("r")
    plane = make_plane(tmp_path, {"policy_version": "v7", "agents": {"r": {"identities": [a.did]}}})
    acts = [r for r in plane.ledger.iter_all() if r["kind"] == "control" and r["action"]["capability"] == "aab.policy.activate"]
    assert acts[0]["policy_version"] == "v7" and acts[0]["detail"]["policy_digest"] == load_policy(plane.policy_path).digest
