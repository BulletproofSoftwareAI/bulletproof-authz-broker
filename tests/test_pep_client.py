"""The PEP library (App. A.5): trust only the signed decision, fail closed, record outages."""

import json

import httpx
import pytest

from aab.crypto import SigningKey
from aab.engine import PepCaller
from aab.models import DecideRequest
from aab.pep.a2a import a2a_request, child_chain, decode_header, encode_header
from aab.pep.client import UNAVAILABLE, UNFULFILLABLE, UNVERIFIED, OutageJournal, PepClient, inject_headers
from helpers import Agent, base_policy, make_plane


class Bridge:
    """httpx transport that serves the PDP's endpoints in-process, with fault injection."""

    def __init__(self, plane):
        self.plane = plane
        self.down = False
        self.mutate = None
        self.outages = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        if self.down:
            raise httpx.ConnectTimeout("timeout")
        caller = PepCaller("pep-under-test", frozenset({"pep"}))
        body = json.loads(request.content)
        if request.url.path == "/v1/decide":
            r = self.plane.decide(DecideRequest.model_validate(body), caller)
            if self.mutate:
                r = self.mutate(r)
            return httpx.Response(200, json=r)
        if request.url.path == "/v1/outages":
            self.outages.append(body)
            self.plane.record_outage(caller, body)
            return httpx.Response(200, json={})
        if request.url.path == "/v1/credentials/redeem":
            pending, cred = self.plane.broker.redeem(body["credential_id"], body["decision_id"], caller.name)
            return httpx.Response(200, json={"credential": cred.material, "expires_at": cred.expires_at, "inject": pending.inject})
        return httpx.Response(404)


@pytest.fixture
def env(tmp_path):
    a = Agent("writer")
    doc = base_policy(a)
    doc["agents"]["writer"]["credentials"] = {"db.write": {"ref": "dev://w", "ttl_s": 60}}
    plane = make_plane(tmp_path, doc)
    bridge = Bridge(plane)
    client = PepClient("http://pdp", "t", plane.node_id, transport=httpx.MockTransport(bridge), journal=OutageJournal(tmp_path / "outages.jsonl"))
    return client, bridge, plane, a, tmp_path


def test_allow_and_credential_injection(env):
    client, _, _, a, _ = env
    d = client.decide(a.request(capability="db.write", verb="update"))
    assert d.allowed and d.obligations
    cred = client.redeem(d, d.obligations[0])
    headers = inject_headers(cred, d.obligations[0]["inject"])
    assert headers["Authorization"].startswith("Bearer dev_")


def test_pinned_key_mismatch_denies(env):
    client, bridge, plane, a, _ = env
    other = PepClient("http://pdp", "t", SigningKey.generate().did, transport=httpx.MockTransport(bridge))
    d = other.decide(a.request())
    assert not d.allowed and d.reason == UNVERIFIED


@pytest.mark.parametrize("field, value", [("decision", "allow"), ("resource", {"id": "x", "classification": "internal"}), ("expires_at", "2000-01-01T00:00:00+00:00")])
def test_tampered_or_stale_decision_denies(env, field, value):
    client, bridge, plane, a, _ = env
    bridge.mutate = lambda r: dict(r, **{field: value})
    d = client.decide(a.request(capability="db.drop", verb="drop"))
    assert not d.allowed and d.reason == UNVERIFIED


def test_decision_for_another_request_denies(env):
    client, bridge, plane, a, _ = env
    other = plane.decide(a.request(resource="orders/other"), PepCaller("x", frozenset({"pep"})))
    bridge.mutate = lambda r: other
    d = client.decide(a.request(resource="orders/mine"))
    assert not d.allowed and d.reason == UNVERIFIED


def test_unfulfillable_obligation_denies(env):
    client, bridge, plane, a, _ = env
    limited = PepClient("http://pdp", "t", plane.node_id, transport=httpx.MockTransport(bridge), supported_obligations=frozenset())
    d = limited.decide(a.request(capability="db.write", verb="update"))
    assert not d.allowed and d.reason == UNFULFILLABLE


def test_fail_closed_then_outage_recorded(env):
    client, bridge, plane, a, tmp_path = env
    bridge.down = True
    d = client.decide(a.request())
    assert (d.decision, d.reason, d.fail_closed) == ("deny", UNAVAILABLE, True)
    nc = client.decide(a.request(), consequential=False)
    assert nc.allowed and not nc.fail_closed  # PRD §7: only consequential actions must fail closed
    bridge.down = False
    assert client.decide(a.request()).allowed
    assert bridge.outages and bridge.outages[0]["denied_count"] == 2 and bridge.outages[0]["consequential_denied"] == 1
    outages = [r for r in plane.ledger.iter_all() if (r.get("action") or {}).get("capability") == "aab.outage"]
    assert len(outages) == 1
    journal = [json.loads(line) for line in (tmp_path / "outages.jsonl").read_text().splitlines()]
    assert [e["event"] for e in journal] == ["pdp_unavailable", "pdp_unavailable", "pdp_recovered"]


def test_a2a_helpers_roundtrip():
    a = Agent("conductor")
    p = a.principal()
    assert decode_header(encode_header(p)) == p
    req = DecideRequest.model_validate(a2a_request(p, "worker"))
    assert req.resource.id == "agent:worker" and req.surface == "a2a"
    assert child_chain([{"agent_instance": "x", "decision_id": "d0"}], "y", "d1")[-1] == {"agent_instance": "y", "decision_id": "d1"}
