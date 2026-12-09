"""F0.1 decision endpoint, F0.2 four-axis evaluation, modes, signatures."""

from datetime import datetime, timedelta, timezone
from decimal import Decimal

import pytest

from aab.canonical import digest, without
from aab.crypto import verify
from aab.models import request_digest_body
from helpers import PEP, Agent, base_policy, make_plane


@pytest.fixture
def agent():
    return Agent("research-agent")


@pytest.fixture
def plane(tmp_path, agent):
    return make_plane(tmp_path, base_policy(agent))


def test_allow_within_grant_is_signed_and_bound_to_request(plane, agent):
    req = agent.request()
    r = plane.decide(req, PEP)
    assert r["decision"] == "allow" and r["reason"] == "within grant"
    assert verify(plane.key.public, without(r, "signature"), r["signature"])
    assert r["request_digest"] == digest(request_digest_body(req))
    assert r["node_id"] == plane.node_id
    rec = plane.ledger.get(r["decision_id"])
    assert rec["decision"] == "allow" and rec["mode"] == "enforce"


def test_unknown_action_denied_by_default(plane, agent):
    r = plane.decide(agent.request(capability="never.heard.of", verb="do"), PEP)
    assert (r["decision"], r["reason"]) == ("deny", "capability not granted")


def test_verb_outside_capability_denied(plane, agent):
    r = plane.decide(agent.request(capability="db.write", verb="delete"), PEP)
    assert r["decision"] == "deny" and r["failed_axis"] == "capability"


# F0.2 — each axis independently: one violation denies, everything else in grant.
@pytest.mark.parametrize(
    "kwargs, axis, reason",
    [
        ({"capability": "db.drop", "verb": "drop"}, "capability", "capability not granted"),
        ({"classification": "restricted"}, "classification", "classification exceeds ceiling"),
        ({"classification": "top-secret"}, "classification", "classification exceeds ceiling"),
        ({"reach": "partner"}, "reach", "reach denied"),
        ({"reach": "web:example.com"}, "reach", "reach denied"),
        ({"reach": None}, "reach", "reach denied"),
    ],
)
def test_single_axis_violation_denies(plane, agent, kwargs, axis, reason):
    r = plane.decide(agent.request(**kwargs), PEP)
    assert (r["decision"], r["failed_axis"], r["reason"]) == ("deny", axis, reason)


def test_time_axis(tmp_path, agent):
    now = datetime.now(timezone.utc)
    grant = {
        "capabilities": {"db.read": ["get"]},
        "ceiling": "internal",
        "reach": ["internal"],
        "time": {"not_after": (now - timedelta(minutes=1)).isoformat()},
    }
    plane = make_plane(tmp_path, base_policy(agent, grant=grant))
    r = plane.decide(agent.request(), PEP)
    assert (r["decision"], r["failed_axis"], r["reason"]) == ("deny", "time", "out of time window")


def test_weekly_time_window(tmp_path, agent):
    monday_9 = datetime(2026, 12, 7, 9, 0, tzinfo=timezone.utc)
    grant = {"capabilities": {"db.read": ["get"]}, "ceiling": "internal", "reach": ["internal"],
             "time": {"windows": [{"days": ["mon", "tue", "wed", "thu", "fri"], "hours": "08:00-18:00"}]}}
    clock = {"t": monday_9}
    plane = make_plane(tmp_path, base_policy(agent, grant=grant), clock=lambda: clock["t"])
    assert plane.decide(agent.request(at=clock["t"].timestamp()), PEP)["decision"] == "allow"
    clock["t"] = monday_9 + timedelta(days=5)  # Saturday
    assert plane.decide(agent.request(at=clock["t"].timestamp()), PEP)["failed_axis"] == "time"


def test_spend_axis(tmp_path, agent):
    grant = {"capabilities": {"pay.send": ["create"]}, "ceiling": "internal", "reach": ["internal"],
             "budget": {"limit": "100.00", "currency": "USD", "period": "day"}}
    plane = make_plane(tmp_path, base_policy(agent, grant=grant))
    pay = lambda amt, cur="USD": plane.decide(agent.request(capability="pay.send", verb="create", amount=Decimal(amt), currency=cur), PEP)
    assert pay("60")["decision"] == "allow"
    r = pay("50")
    assert (r["decision"], r["failed_axis"], r["reason"]) == ("deny", "spend", "budget exceeded")
    assert pay("40")["decision"] == "allow"  # exactly the remainder
    assert pay("0.01")["failed_axis"] == "spend"
    # The budget survives a restart: spend is rebuilt from the ledger.
    plane2 = make_plane(tmp_path, base_policy(agent, grant=grant))
    assert plane2.decide(agent.request(capability="pay.send", verb="create", amount=Decimal("1"), currency="USD"), PEP)["failed_axis"] == "spend"


def test_spend_without_budget_or_wrong_currency_denied(tmp_path, agent):
    plane = make_plane(tmp_path, base_policy(agent))
    r = plane.decide(agent.request(amount=Decimal("1"), currency="USD"), PEP)
    assert r["failed_axis"] == "spend"
    grant = {"capabilities": {"db.read": ["get"]}, "ceiling": "internal", "reach": ["internal"], "budget": {"limit": "10", "currency": "EUR"}}
    other = tmp_path / "eur"
    other.mkdir()
    plane = make_plane(other, base_policy(agent, grant=grant))
    assert plane.decide(agent.request(amount=Decimal("1"), currency="USD"), PEP)["failed_axis"] == "spend"


def test_amount_requires_currency(agent):
    with pytest.raises(ValueError):
        agent.request(amount=Decimal("1"))


# --- identity is the gate ---------------------------------------------------

def test_unverified_identity_denied_even_in_observe(tmp_path, agent):
    plane = make_plane(tmp_path, base_policy(agent, mode="observe"))
    req = agent.request()
    req.principal.identity.proof = Agent("research-agent").proof()  # someone else's key
    r = plane.decide(req, PEP)
    assert (r["decision"], r["reason"]) == ("deny", "identity not verified")


def test_expired_and_wrong_audience_proofs(plane, agent):
    req = agent.request()
    req.principal.identity.proof = agent.proof(lifetime=-10)
    assert plane.decide(req, PEP)["reason"] == "identity not verified"
    req.principal.identity.proof = agent.proof(aud="someone-else")
    assert plane.decide(req, PEP)["reason"] == "identity not verified"
    req.principal.identity.proof = agent.proof(lifetime=100000)
    assert plane.decide(req, PEP)["reason"] == "identity not verified"


def test_proof_for_other_instance_denied(plane, agent):
    req = agent.request()
    req.principal.agent_instance = "nhi_someone_else"
    assert plane.decide(req, PEP)["reason"] == "identity not verified"


def test_proof_bound_to_request(plane, agent):
    req = agent.request()
    body = request_digest_body(req)
    body["principal"]["identity"].pop("proof")
    req.principal.identity.proof = agent.proof(request_digest=digest(body))
    assert plane.decide(req, PEP)["decision"] == "allow"
    req2 = agent.request(resource="orders/2")
    req2.principal.identity.proof = req.principal.identity.proof  # replay onto another request
    assert plane.decide(req2, PEP)["reason"] == "identity not verified"


def test_verified_identity_claiming_another_class_denied(tmp_path):
    a, b = Agent("reader"), Agent("writer")
    plane = make_plane(tmp_path, base_policy(a, b))
    req = a.request()
    req.principal.agent_class = "writer"  # a's real key, b's class
    r = plane.decide(req, PEP)
    assert (r["decision"], r["reason"]) == ("deny", "identity not bound to agent class")


def test_unenrolled_class_denied(tmp_path, agent):
    plane = make_plane(tmp_path, base_policy(Agent("other")))
    assert plane.decide(agent.request(), PEP)["reason"] == "identity not bound to agent class"


def test_version_pinning(tmp_path, agent):
    doc = base_policy(agent)
    doc["agents"]["research-agent"]["versions"] = ["sha256:" + "1" * 64]
    plane = make_plane(tmp_path, doc)
    r = plane.decide(agent.request(), PEP)
    assert r["reason"] == "identity not bound to agent class"


# --- modes ------------------------------------------------------------------

def test_observe_mode_never_blocks_but_records_would_be(tmp_path, agent):
    plane = make_plane(tmp_path, base_policy(agent, mode="observe"))
    r = plane.decide(agent.request(capability="db.drop", verb="drop"), PEP)
    assert r["decision"] == "allow" and r["would_be"] == "deny" and r["mode"] == "observe"
    rec = plane.ledger.get(r["decision_id"])
    assert rec["would_be"] == "deny" and rec["failed_axis"] == "capability"


def test_request_cannot_downgrade_enforce(plane, agent):
    r = plane.decide(agent.request(capability="db.drop", verb="drop", mode="observe"), PEP)
    assert r["decision"] == "deny" and r["mode"] == "enforce"


def test_request_can_upgrade_observe(tmp_path, agent):
    plane = make_plane(tmp_path, base_policy(agent, mode="observe"))
    r = plane.decide(agent.request(capability="db.drop", verb="drop", mode="enforce"), PEP)
    assert r["decision"] == "deny"


# --- escalation (human approval surface) -------------------------------------

def test_escalation_approve_and_redeem_once(tmp_path, agent):
    grant = {"capabilities": {"db.read": ["get"]}, "ceiling": "internal", "reach": ["internal"],
             "escalate": {"capabilities": {"db.delete": ["delete"]}}}
    plane = make_plane(tmp_path, base_policy(agent, grant=grant))
    r = plane.decide(agent.request(capability="db.delete", verb="delete"), PEP)
    assert r["decision"] == "escalate" and r["escalation_id"]
    esc = plane.ledger.get_escalation(r["escalation_id"])
    assert esc["summary"]["action"]["capability"] == "db.delete"  # full context for the human
    # Not approved yet: re-asking with the id does not allow.
    r2 = plane.decide(agent.request(capability="db.delete", verb="delete", approval_id=r["escalation_id"]), PEP)
    assert r2["decision"] == "deny" and r2["reason"] == "approval not valid for this request"
    plane.decide_escalation(r["escalation_id"], approve=True, actor="alice")
    # An approval for this action does not cover a different resource.
    other = plane.decide(agent.request(capability="db.delete", verb="delete", resource="orders/9", approval_id=r["escalation_id"]), PEP)
    assert other["decision"] == "deny"
    ok = plane.decide(agent.request(capability="db.delete", verb="delete", approval_id=r["escalation_id"]), PEP)
    assert (ok["decision"], ok["reason"]) == ("allow", "approved by human")
    assert plane.ledger.get(ok["decision_id"])["human_actor"] == "alice"
    again = plane.decide(agent.request(capability="db.delete", verb="delete", approval_id=r["escalation_id"]), PEP)
    assert again["decision"] == "deny"  # single use


def test_rejected_escalation_cannot_be_used(tmp_path, agent):
    grant = {"capabilities": {}, "ceiling": "internal", "reach": ["internal"], "escalate": {"capabilities": {"db.delete": ["*"]}}}
    plane = make_plane(tmp_path, base_policy(agent, grant=grant))
    r = plane.decide(agent.request(capability="db.delete", verb="delete"), PEP)
    plane.decide_escalation(r["escalation_id"], approve=False, actor="bob")
    with pytest.raises(ValueError):
        plane.decide_escalation(r["escalation_id"], approve=True, actor="bob")
    r2 = plane.decide(agent.request(capability="db.delete", verb="delete", approval_id=r["escalation_id"]), PEP)
    assert r2["decision"] == "deny"


def test_approval_never_overrides_a_hard_axis(tmp_path, agent):
    grant = {"capabilities": {}, "ceiling": "internal", "reach": ["internal"], "escalate": {"capabilities": {"db.delete": ["*"]}}}
    plane = make_plane(tmp_path, base_policy(agent, grant=grant))
    r = plane.decide(agent.request(capability="db.delete", verb="delete", classification="restricted"), PEP)
    assert r["decision"] == "deny"  # classification denies before any escalation


def test_spend_escalates_above_threshold(tmp_path, agent):
    grant = {"capabilities": {"pay.send": ["create"]}, "ceiling": "internal", "reach": ["internal"],
             "budget": {"limit": "1000", "currency": "USD"}, "escalate": {"above_amount": "100"}}
    plane = make_plane(tmp_path, base_policy(agent, grant=grant))
    assert plane.decide(agent.request(capability="pay.send", verb="create", amount=Decimal("99"), currency="USD"), PEP)["decision"] == "allow"
    r = plane.decide(agent.request(capability="pay.send", verb="create", amount=Decimal("101"), currency="USD"), PEP)
    assert (r["decision"], r["failed_axis"]) == ("escalate", "spend")


# --- freeze -------------------------------------------------------------------

def test_freeze_instance_and_class_and_survives_restart(tmp_path, agent):
    plane = make_plane(tmp_path, base_policy(agent, mode="observe"))
    plane.freeze(actor="oncall", agent_instance=agent.instance, reason="rogue")
    r = plane.decide(agent.request(), PEP)
    assert (r["decision"], r["reason"]) == ("deny", "frozen")  # even in observe mode
    plane2 = make_plane(tmp_path, base_policy(agent, mode="observe"))
    assert plane2.decide(agent.request(), PEP)["reason"] == "frozen"
    plane2.freeze(actor="oncall", agent_instance=agent.instance, unfreeze=True)
    assert plane2.decide(agent.request(), PEP)["decision"] == "allow"
    plane2.freeze(actor="oncall", agent_class="research-agent")
    assert plane2.decide(agent.request(), PEP)["reason"] == "frozen"
