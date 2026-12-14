"""The responder role: an automated responder (AgentXDR) may freeze, and may lift
only a freeze a responder made. It reads nothing and decides nothing."""

import hashlib

import pytest
from fastapi.testclient import TestClient

from aab.auth import AuthConfigError, TokenEntry, TokenStore
from aab.server import create_app
from helpers import PEP, Agent, base_policy, make_plane

TOKENS = {
    "pep": ("gateway", ["pep"]),
    "op": ("oncall", ["operator"]),
    "resp": ("agentxdr-contain", ["responder"]),
    "both": ("lead", ["operator", "responder"]),
    "pr": ("gw-responder", ["pep", "responder"]),
}
CLS = {"agent_class": "research-agent"}


def _store():
    return TokenStore([TokenEntry(n, hashlib.sha256(t.encode()).digest(), frozenset(r)) for t, (n, r) in TOKENS.items()])


def H(tok):
    return {"Authorization": f"Bearer {tok}"}


def SU(tok, reason="confirmed with the owner"):
    return {"step_up": {"token": tok, "reason": reason}}


def _env(tmp_path, agent):
    plane = make_plane(tmp_path, base_policy(agent))
    return TestClient(create_app(plane, _store()), raise_server_exceptions=False), plane


@pytest.fixture
def agent():
    return Agent("research-agent")


@pytest.fixture
def env(tmp_path, agent):
    return _env(tmp_path, agent)


def test_responder_freezes_and_lifts_its_own_freeze(env, agent):
    client, plane = env
    r = client.post("/v1/freeze", json={**CLS, "reason": "exfiltration"}, headers=H("resp"))
    assert r.status_code == 200
    rec = r.json()
    assert rec["role"] == "responder" and rec["human_actor"] == "agentxdr-contain"
    assert plane.decide(agent.request(), PEP)["reason"] == "frozen"
    r = client.post("/v1/unfreeze", json=CLS, headers=H("resp"))
    assert r.status_code == 200 and r.json()["role"] == "responder"
    assert plane.decide(agent.request(), PEP)["decision"] == "allow"


def test_responder_cannot_lift_an_operator_freeze(env, agent):
    client, plane = env
    client.post("/v1/freeze", json=CLS, headers=H("op"))
    r = client.post("/v1/unfreeze", json=CLS, headers=H("resp"))
    assert r.status_code == 403 and "responder" in r.json()["detail"]
    assert plane.decide(agent.request(), PEP)["reason"] == "frozen"
    # Nothing was written for the refused call.
    caps = [c["action"]["capability"] for c in plane.ledger.iter_kind("control")]
    assert caps.count("aab.freeze") == 1 and "aab.unfreeze" not in caps


def test_operator_refreeze_takes_the_freeze_over(env, agent):
    client, plane = env
    client.post("/v1/freeze", json=CLS, headers=H("resp"))
    client.post("/v1/freeze", json=CLS, headers=H("op"))
    assert client.post("/v1/unfreeze", json=CLS, headers=H("resp")).status_code == 403
    assert client.post("/v1/unfreeze", json={**CLS, **SU("op")}, headers=H("op")).status_code == 200
    assert plane.decide(agent.request(), PEP)["decision"] == "allow"


def test_refreezing_an_operator_freeze_does_not_hand_it_to_the_responder(tmp_path, agent):
    client, plane = _env(tmp_path, agent)
    client.post("/v1/freeze", json=CLS, headers=H("op"))
    assert client.post("/v1/freeze", json=CLS, headers=H("resp")).status_code == 200
    assert client.post("/v1/unfreeze", json=CLS, headers=H("resp")).status_code == 403
    assert plane.decide(agent.request(), PEP)["reason"] == "frozen"
    client2, plane2 = _env(tmp_path, agent)  # the same after a restart
    assert client2.post("/v1/unfreeze", json=CLS, headers=H("resp")).status_code == 403
    assert plane2.decide(agent.request(), PEP)["reason"] == "frozen"


def test_responder_cannot_lift_what_is_not_frozen(env):
    client, _ = env
    assert client.post("/v1/unfreeze", json=CLS, headers=H("resp")).status_code == 403
    assert client.post("/v1/unfreeze", json={"agent_instance": "nhi-1"}, headers=H("resp")).status_code == 403


def test_responder_freezes_are_scoped_by_target(env, agent):
    client, plane = env
    client.post("/v1/freeze", json={"agent_instance": agent.instance}, headers=H("resp"))
    client.post("/v1/freeze", json=CLS, headers=H("op"))
    # Its own instance freeze it may lift; the operator's class freeze it may not.
    assert client.post("/v1/unfreeze", json={"agent_instance": agent.instance}, headers=H("resp")).status_code == 200
    assert client.post("/v1/unfreeze", json=CLS, headers=H("resp")).status_code == 403
    assert plane.decide(agent.request(), PEP)["reason"] == "frozen"


def test_operator_plus_responder_acts_as_operator(env):
    client, plane = env
    client.post("/v1/freeze", json=CLS, headers=H("op"))
    # It holds operator, so lifting a freeze is a person's change and needs a step-up.
    assert client.post("/v1/unfreeze", json=CLS, headers=H("both")).status_code == 403
    r = client.post("/v1/unfreeze", json={**CLS, **SU("both")}, headers=H("both"))
    assert r.status_code == 200 and "role" not in r.json()
    assert "role" not in client.post("/v1/freeze", json=CLS, headers=H("both")).json()


def test_responder_with_other_roles_stays_a_responder(env):
    client, _ = env
    client.post("/v1/freeze", json=CLS, headers=H("op"))
    assert client.post("/v1/unfreeze", json=CLS, headers=H("pr")).status_code == 403
    assert client.post("/v1/freeze", json={"agent_instance": "nhi-2"}, headers=H("pr")).json()["role"] == "responder"


def test_only_operators_release_instance_names(env):
    client, _ = env
    for tok in ("resp", "pep", "pr"):
        assert client.post("/v1/instances/release", json={"agent_instance": "x"}, headers=H(tok)).status_code == 403
    r = client.post("/v1/instances/release", json={"agent_instance": "x", "reason": "wrong owner", **SU("op", "wrong owner")}, headers=H("op"))
    assert r.status_code == 200 and r.json()["target"] == {"agent_instance": "x"}


def test_release_with_owner_over_http(env, agent):
    client, plane = env
    plane.decide(agent.request(), PEP)
    r = client.post("/v1/instances/release", json={"agent_instance": agent.instance, "owner": agent.did, **SU("op")}, headers=H("op"))
    assert r.status_code == 200 and r.json()["target"]["owner"] == agent.did
    r = client.post("/v1/instances/release", json={"agent_instance": agent.instance, "owner": agent.did + "x", **SU("op")}, headers=H("op"))
    assert r.status_code == 422


def test_view_labels_are_refused_as_targets(env):
    client, _ = env
    assert client.post("/v1/freeze", json={"agent_instance": "unverified:x"}, headers=H("op")).status_code == 422
    assert client.post("/v1/freeze", json={"agent_class": "unverified:x"}, headers=H("op")).status_code == 422
    assert client.post("/v1/instances/release", json={"agent_instance": "unverified:x"}, headers=H("op")).status_code == 422


def test_operator_records_keep_their_shape(env):
    client, _ = env
    assert "role" not in client.post("/v1/freeze", json=CLS, headers=H("op")).json()


def test_responder_ownership_survives_restart(tmp_path, agent):
    client, _ = _env(tmp_path, agent)
    client.post("/v1/freeze", json=CLS, headers=H("resp"))
    client.post("/v1/freeze", json={"agent_instance": agent.instance}, headers=H("op"))
    client2, plane2 = _env(tmp_path, agent)
    assert client2.post("/v1/unfreeze", json={"agent_instance": agent.instance}, headers=H("resp")).status_code == 403
    assert client2.post("/v1/unfreeze", json=CLS, headers=H("resp")).status_code == 200
    assert plane2.decide(agent.request(), PEP)["reason"] == "frozen"  # the operator's instance freeze stands


@pytest.mark.parametrize(
    "method,path,body",
    [
        ("get", "/v1/feed", None),
        ("get", "/v1/freezes", None),
        ("get", "/v1/escalations", None),
        ("get", "/v1/policy", None),
        ("post", "/v1/policy/reload", None),
        ("get", "/v1/replay?agent_instance=x", None),
        ("get", "/v1/ledger/verify", None),
        ("post", "/v1/decide", {}),
    ],
)
def test_responder_reads_and_decides_nothing(env, method, path, body):
    client, _ = env
    kw = {"json": body} if body is not None else {}
    assert getattr(client, method)(path, headers=H("resp"), **kw).status_code == 403


def test_whoami_lists_the_role(env):
    client, _ = env
    assert client.get("/v1/whoami", headers=H("resp")).json()["roles"] == ["responder"]


def test_tokens_file_accepts_the_role(tmp_path):
    f = tmp_path / "tokens.yaml"
    f.write_text("tokens:\n  - {name: agentxdr-contain, sha256: '" + "a" * 64 + "', roles: [responder]}\n")
    assert TokenStore.load(f).entries[0].roles == frozenset({"responder"})
    f.write_text("tokens:\n  - {name: x, sha256: '" + "a" * 64 + "', roles: [contain]}\n")
    with pytest.raises(AuthConfigError):
        TokenStore.load(f)
