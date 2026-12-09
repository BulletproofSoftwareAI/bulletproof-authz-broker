"""F0.3 delegation intersection: a child can never exceed its parent."""

from datetime import datetime, timedelta, timezone

import pytest

from helpers import PEP, Agent, base_policy, make_plane

PARENT_GRANT = {
    "capabilities": {"a2a.invoke": ["*"], "db.read": ["get"]},
    "ceiling": "internal",
    "reach": ["internal"],
}
CHILD_GRANT = {  # declared broader than the parent on every axis
    "capabilities": {"db.read": ["get"], "db.write": ["update"], "a2a.invoke": ["*"]},
    "ceiling": "restricted",
    "reach": ["internal", "partner"],
}


@pytest.fixture
def setup(tmp_path):
    conductor, worker = Agent("conductor"), Agent("worker")
    doc = {"policy_version": "t", "agents": {
        "conductor": {"mode": "enforce", "identities": [conductor.did], "grant": PARENT_GRANT},
        "worker": {"mode": "enforce", "identities": [worker.did], "grant": CHILD_GRANT},
    }}
    plane = make_plane(tmp_path, doc)
    task = plane.decide(conductor.request(capability="a2a.invoke", verb="invoke", resource="agent:worker"), PEP)
    assert task["decision"] == "allow"
    link = [{"agent_instance": conductor.instance, "decision_id": task["decision_id"]}]
    return plane, conductor, worker, link, task


def test_child_within_both_grants_allowed(setup):
    plane, _, worker, link, _ = setup
    r = plane.decide(worker.request(chain=link), PEP)
    assert r["decision"] == "allow"
    rec = plane.ledger.get(r["decision_id"])
    assert rec["delegation_chain"] == [link[0]["decision_id"]]  # chain recorded


@pytest.mark.parametrize(
    "kwargs, axis",
    [
        ({"capability": "db.write", "verb": "update"}, "capability"),
        ({"classification": "confidential"}, "classification"),
        ({"reach": "partner"}, "reach"),
    ],
)
def test_child_denied_authority_parent_lacks(setup, kwargs, axis):
    plane, _, worker, link, _ = setup
    # Without the chain the child's own grant allows it...
    assert plane.decide(worker.request(**kwargs), PEP)["decision"] == "allow"
    # ...acting for the conductor, the intersection does not.
    r = plane.decide(worker.request(chain=link, **kwargs), PEP)
    assert (r["decision"], r["reason"], r["failed_axis"]) == ("deny", "delegation intersection denied", axis)
    assert plane.ledger.get(r["decision_id"])["failed_link"] == 0


def test_forged_link_wrong_instance(setup):
    plane, _, worker, link, _ = setup
    bad = [{"agent_instance": "nhi_impostor", "decision_id": link[0]["decision_id"]}]
    r = plane.decide(worker.request(chain=bad), PEP)
    assert (r["decision"], r["reason"]) == ("deny", "delegation chain invalid")


def test_unknown_parent_decision(setup):
    plane, conductor, worker, _, _ = setup
    r = plane.decide(worker.request(chain=[{"agent_instance": conductor.instance, "decision_id": "dcn_NOPE"}]), PEP)
    assert r["reason"] == "delegation chain invalid"


def test_parent_decision_for_another_target(setup):
    plane, conductor, worker, _, _ = setup
    other = plane.decide(conductor.request(capability="a2a.invoke", verb="invoke", resource="agent:somebody-else"), PEP)
    r = plane.decide(worker.request(chain=[{"agent_instance": conductor.instance, "decision_id": other["decision_id"]}]), PEP)
    assert r["reason"] == "delegation chain invalid"


def test_non_delegation_decision_cannot_be_a_link(setup):
    plane, conductor, worker, _, _ = setup
    read = plane.decide(conductor.request(), PEP)
    r = plane.decide(worker.request(chain=[{"agent_instance": conductor.instance, "decision_id": read["decision_id"]}]), PEP)
    assert r["reason"] == "delegation chain invalid"


def test_denied_parent_decision_cannot_be_a_link(setup):
    plane, conductor, worker, _, _ = setup
    denied = plane.decide(conductor.request(capability="a2a.invoke", verb="invoke", resource="agent:worker", classification="restricted"), PEP)
    assert denied["decision"] == "deny"
    r = plane.decide(worker.request(chain=[{"agent_instance": conductor.instance, "decision_id": denied["decision_id"]}]), PEP)
    assert r["reason"] == "delegation chain invalid"


def test_stale_delegation(tmp_path):
    conductor, worker = Agent("conductor"), Agent("worker")
    doc = {"policy_version": "t", "delegation": {"max_age_s": 60}, "agents": {
        "conductor": {"mode": "enforce", "identities": [conductor.did], "grant": PARENT_GRANT},
        "worker": {"mode": "enforce", "identities": [worker.did], "grant": CHILD_GRANT},
    }}
    clock = {"t": datetime.now(timezone.utc)}
    plane = make_plane(tmp_path, doc, clock=lambda: clock["t"])
    task = plane.decide(conductor.request(capability="a2a.invoke", verb="invoke", resource="agent:worker"), PEP)
    clock["t"] += timedelta(seconds=120)
    r = plane.decide(worker.request(chain=[{"agent_instance": conductor.instance, "decision_id": task["decision_id"]}], at=clock["t"].timestamp()), PEP)
    assert r["reason"] == "delegation chain invalid"


def test_frozen_parent_freezes_children(setup):
    plane, conductor, worker, link, _ = setup
    plane.freeze(actor="oncall", agent_instance=conductor.instance)
    r = plane.decide(worker.request(chain=link), PEP)
    assert (r["decision"], r["reason"]) == ("deny", "frozen")


def test_three_level_chain_and_consistency(tmp_path):
    a, b, c = Agent("a"), Agent("b"), Agent("c")
    g = {"capabilities": {"a2a.invoke": ["*"], "db.read": ["get"]}, "ceiling": "internal", "reach": ["internal"]}
    doc = {"policy_version": "t", "agents": {x.agent_class: {"mode": "enforce", "identities": [x.did], "grant": g} for x in (a, b, c)}}
    plane = make_plane(tmp_path, doc)
    d1 = plane.decide(a.request(capability="a2a.invoke", verb="invoke", resource="agent:b"), PEP)
    l1 = [{"agent_instance": a.instance, "decision_id": d1["decision_id"]}]
    d2 = plane.decide(b.request(capability="a2a.invoke", verb="invoke", resource="agent:c", chain=l1), PEP)
    assert d2["decision"] == "allow"
    l2 = l1 + [{"agent_instance": b.instance, "decision_id": d2["decision_id"]}]
    assert plane.decide(c.request(chain=l2), PEP)["decision"] == "allow"
    # Dropping the root link makes b's decision inconsistent with the chain presented.
    r = plane.decide(c.request(chain=l2[1:]), PEP)
    assert r["reason"] == "delegation chain invalid"


def test_child_spend_counts_against_parent_budget(tmp_path):
    from decimal import Decimal

    parent, child = Agent("parent"), Agent("child")
    pg = {"capabilities": {"a2a.invoke": ["*"], "pay.send": ["create"]}, "ceiling": "internal", "reach": ["internal"],
          "budget": {"limit": "100", "currency": "USD"}}
    cg = {"capabilities": {"pay.send": ["create"]}, "ceiling": "internal", "reach": ["internal"],
          "budget": {"limit": "1000", "currency": "USD"}}
    doc = {"policy_version": "t", "agents": {
        "parent": {"mode": "enforce", "identities": [parent.did], "grant": pg},
        "child": {"mode": "enforce", "identities": [child.did], "grant": cg}}}
    plane = make_plane(tmp_path, doc)
    d = plane.decide(parent.request(capability="a2a.invoke", verb="invoke", resource="agent:child"), PEP)
    link = [{"agent_instance": parent.instance, "decision_id": d["decision_id"]}]
    pay = lambda amt: plane.decide(child.request(capability="pay.send", verb="create", chain=link, amount=Decimal(amt), currency="USD"), PEP)
    assert pay("80")["decision"] == "allow"
    r = pay("30")  # child has 920 left, parent only 20: min across the chain
    assert (r["decision"], r["reason"], r["failed_axis"]) == ("deny", "delegation intersection denied", "spend")
