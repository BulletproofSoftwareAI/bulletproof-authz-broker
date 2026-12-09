"""The PDP HTTP API: roles, error shaping, feed/replay/freeze, escalations, propose."""

import hashlib

import pytest
from fastapi.testclient import TestClient

from aab.auth import TokenEntry, TokenStore
from aab.server import create_app
from helpers import Agent, base_policy, make_plane

TOKENS = {
    "pep": ("gateway", ["pep"]),
    "op": ("oncall", ["operator"]),
    "appr": ("alice", ["approver"]),
    "aud": ("auditor", ["auditor"]),
}


def _store():
    return TokenStore([TokenEntry(name, hashlib.sha256(tok.encode()).digest(), frozenset(roles)) for tok, (name, roles) in TOKENS.items()])


def H(tok):
    return {"Authorization": f"Bearer {tok}"}


@pytest.fixture
def env(tmp_path):
    a = Agent("research-agent")
    grant = {"capabilities": {"db.read": ["get"], "a2a.invoke": ["*"]}, "ceiling": "internal", "reach": ["internal"],
             "escalate": {"capabilities": {"db.delete": ["delete"]}}}
    plane = make_plane(tmp_path, base_policy(a, grant=grant))
    client = TestClient(create_app(plane, _store()), raise_server_exceptions=False)
    return client, plane, a


def body(agent, **kw):
    return agent.request(**kw).model_dump(mode="json", exclude_none=True)


def test_health_and_node_document_public(env):
    client, plane, _ = env
    assert client.get("/health").json()["node_id"] == plane.node_id
    doc = client.get("/.well-known/aab-node.json").json()
    assert doc["node_id"] == plane.node_id and doc["signature"].startswith("ed25519:")


def test_decide_requires_pep_role(env):
    client, _, a = env
    assert client.post("/v1/decide", json=body(a)).status_code == 401
    assert client.post("/v1/decide", json=body(a), headers=H("wrong")).status_code == 401
    assert client.post("/v1/decide", json=body(a), headers=H("op")).status_code == 403
    r = client.post("/v1/decide", json=body(a), headers=H("pep"))
    assert r.status_code == 200 and r.json()["decision"] == "allow"


def test_validation_errors_do_not_echo_input(env):
    client, _, a = env
    b = body(a)
    b["action"]["capability"] = "x" * 5000 + "<script>"
    b["surprise"] = "field"
    r = client.post("/v1/decide", json=b, headers=H("pep"))
    assert r.status_code == 422
    assert "<script>" not in r.text and "xxxxxxxx" not in r.text


def test_internal_errors_are_generic(env, monkeypatch):
    client, plane, a = env
    monkeypatch.setattr(plane, "decide", lambda *_: (_ for _ in ()).throw(RuntimeError("/etc/secret/path leaked")))
    r = client.post("/v1/decide", json=body(a), headers=H("pep"))
    assert r.status_code == 500 and "leaked" not in r.text and "reference" in r.json()


def test_flight_recorder_feed_replay_freeze(env):
    client, plane, a = env
    client.post("/v1/decide", json=body(a), headers=H("pep"))
    feed = client.get("/v1/feed", headers=H("aud")).json()
    assert any(r["kind"] == "decision" for r in feed["records"])
    assert client.get("/v1/feed", headers=H("pep")).status_code == 403
    # One-button freeze.
    assert client.post("/v1/freeze", json={"agent_instance": a.instance, "reason": "2am"}, headers=H("aud")).status_code == 403
    r = client.post("/v1/freeze", json={"agent_instance": a.instance, "reason": "2am"}, headers=H("op"))
    assert r.status_code == 200 and r.json()["human_actor"] == "oncall"
    assert client.post("/v1/decide", json=body(a), headers=H("pep")).json()["reason"] == "frozen"
    replay = client.get("/v1/replay", params={"agent_instance": a.instance}, headers=H("aud")).json()
    kinds = [(r["kind"], r.get("decision") or r["action"]["capability"]) for r in replay["records"]]
    assert kinds == [("decision", "allow"), ("control", "aab.freeze"), ("decision", "deny")]
    assert client.get("/v1/ledger/verify", headers=H("aud")).json()["ok"]


def test_escalation_flow_over_http(env):
    client, plane, a = env
    r = client.post("/v1/decide", json=body(a, capability="db.delete", verb="delete"), headers=H("pep")).json()
    assert r["decision"] == "escalate"
    pending = client.get("/v1/escalations", headers=H("appr")).json()["escalations"]
    assert [e["escalation_id"] for e in pending] == [r["escalation_id"]]
    assert pending[0]["summary"]["principal"]["agent_class"] == "research-agent"
    assert client.post(f"/v1/escalations/{r['escalation_id']}/approve", headers=H("op")).status_code == 403
    ok = client.post(f"/v1/escalations/{r['escalation_id']}/approve", json={"note": "ticket 42"}, headers=H("appr"))
    assert ok.status_code == 200 and ok.json()["human_actor"] == "alice"
    assert client.post(f"/v1/escalations/{r['escalation_id']}/approve", headers=H("appr")).status_code == 409
    done = client.post("/v1/decide", json=body(a, capability="db.delete", verb="delete", approval_id=r["escalation_id"]), headers=H("pep")).json()
    assert done["decision"] == "allow" and done["reason"] == "approved by human"


def test_policy_reload_keeps_old_policy_on_error(env):
    client, plane, a = env
    plane.policy_path.write_text("policy_version: broken\nagents: {x: {identities: []}}\n")
    r = client.post("/v1/policy/reload", headers=H("op"))
    assert r.status_code == 422 and "previous policy still active" in r.text
    assert client.post("/v1/decide", json=body(a), headers=H("pep")).json()["decision"] == "allow"


def test_redeem_over_http(tmp_path):
    a = Agent("writer")
    doc = base_policy(a)
    doc["agents"]["writer"]["credentials"] = {"db.write": {"ref": "dev://w", "ttl_s": 60}}
    plane = make_plane(tmp_path, doc)
    client = TestClient(create_app(plane, _store()))
    d = client.post("/v1/decide", json=body(a, capability="db.write", verb="update"), headers=H("pep")).json()
    ob = d["obligations"][0]
    r = client.post("/v1/credentials/redeem", json={"decision_id": d["decision_id"], "credential_id": ob["credential_id"]}, headers=H("pep"))
    assert r.status_code == 200 and r.headers["cache-control"] == "no-store"
    assert r.json()["credential"]["token"].startswith("dev_")
    again = client.post("/v1/credentials/redeem", json={"decision_id": d["decision_id"], "credential_id": ob["credential_id"]}, headers=H("pep"))
    assert again.status_code == 409


def test_portable_decision_verification_endpoint(env):
    client, plane, a = env
    d = client.post("/v1/decide", json=body(a), headers=H("pep")).json()
    assert client.post("/v1/decisions/verify", json=d).json()["valid"]
    d["decision"] = "deny"
    assert not client.post("/v1/decisions/verify", json=d).json()["valid"]
