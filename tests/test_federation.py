"""Phase 3 federation (PRD §6 Phase 3, F3.1–F3.5): two independent nodes."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from fastapi.testclient import TestClient

from aab.auth import TokenEntry, TokenStore
from aab.canonical import without
from aab.cards import issue_card
from aab.crypto import SigningKey
from aab.engine import ControlPlane
from aab.federation import Federation, FederationError, federation_router, make_report, reconstruct
from aab.ledger import Ledger
from aab.peers import PortableDecisionError, verify_portable_decision
from aab.server import create_app
from helpers import PEP, VERSION, Agent, make_plane

STORE = TokenStore([TokenEntry("op", hashlib.sha256(b"op").digest(), frozenset({"operator", "auditor", "pep"}))])
OP = {"Authorization": "Bearer op"}


def _node(path, doc):
    path.mkdir(exist_ok=True)
    return make_plane(path, doc)


@pytest.fixture
def nodes(tmp_path):
    ka, kb = SigningKey.generate(), SigningKey.generate()
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    ka.save(tmp_path / "a" / "node.pem")
    kb.save(tmp_path / "b" / "node.pem")
    planner = Agent("planner")
    researcher = Agent("researcher")
    # Node A (acme): its planner may delegate to the partner's researcher.
    doc_a = {
        "policy_version": "acme.1",
        "agents": {
            "planner": {
                "mode": "enforce",
                "identities": [planner.did],
                "versions": [VERSION],
                "grant": {"capabilities": {"a2a.invoke": ["invoke"]}, "ceiling": "confidential", "reach": ["internal"]},
            },
            # The partner's researcher, known here only through the partner's signed card.
            "researcher": {
                "mode": "enforce",
                "identities": [f"card-issuer:{kb.did}"],
                "grant": {"capabilities": {"reports.submit": ["create"]}, "ceiling": "internal", "reach": ["internal"]},
            },
        },
        "federation": {
            "peers": {"partner": {"node_id": kb.did, "endpoint": "https://partner.example", "trust": 0.5,
                                  "ceiling": {"capabilities": {"reports.submit": ["create"]}, "ceiling": "internal", "reach": ["internal"]}}},
            "min_reputation": 0.4,
            "report_quota_per_day": 3,
            "publish": {"planner": {"capabilities": ["a2a.invoke"], "endpoints": ["https://acme.example/a2a"], "description": "planning agent"}},
        },
    }
    # Node B (partner): its researcher may read and write docs; acme's delegation is capped to reading.
    doc_b = {
        "policy_version": "partner.1",
        "agents": {
            "researcher": {
                "mode": "enforce",
                "identities": [researcher.did],
                "grant": {"capabilities": {"docs.read": ["get"], "docs.write": ["update"]}, "ceiling": "confidential", "reach": ["internal"]},
            },
            "planner": {
                "mode": "enforce",
                "identities": [f"card-issuer:{ka.did}"],
                "grant": {"capabilities": {"docs.read": ["get"], "a2a.invoke": ["invoke"]}, "ceiling": "confidential", "reach": ["internal"]},
            },
        },
        "federation": {
            "peers": {"acme": {"node_id": ka.did, "endpoint": "https://acme.example", "trust": 1.0,
                               "ceiling": {"capabilities": {"docs.read": ["get"], "a2a.invoke": ["invoke"]}, "ceiling": "internal", "reach": ["internal"]}}},
            "publish": {"researcher": {"capabilities": ["docs.read"]}},
        },
    }
    a, b = _node(tmp_path / "a", doc_a), _node(tmp_path / "b", doc_b)
    fa, fb = Federation(a), Federation(b)
    return {"a": a, "b": b, "fa": fa, "fb": fb, "planner": planner, "researcher": researcher, "ka": ka, "kb": kb, "tmp": tmp_path}


def delegate(n, target="researcher"):
    """Planner at A asks A to delegate to the partner's researcher."""
    d = n["a"].decide(n["planner"].request(capability="a2a.invoke", verb="invoke", resource=f"agent:{target}", reach="internal"), PEP)
    link = {"decision_id": d["decision_id"], "node_id": n["a"].node_id, "decision": d, "agent_instance": n["researcher"].instance}
    return d, link


# --- F3.2 portable decisions --------------------------------------------------------------


def test_decision_signed_by_one_node_verifies_at_another(nodes):
    d, _ = delegate(nodes)
    assert d["decision"] == "allow"
    assert verify_portable_decision(d, nodes["b"].peers)["decision_id"] == d["decision_id"]
    client = TestClient(create_app(nodes["b"], STORE))
    assert client.post("/v1/decisions/verify", json=d).json() == {"valid": True, "node_id": nodes["a"].node_id}
    for tampered in (dict(d, decision="deny"), dict(d, resource={"id": "agent:other", "classification": "internal"})):
        assert client.post("/v1/decisions/verify", json=tampered).json()["valid"] is False
    stranger = _node(nodes["tmp"] / "c", {"policy_version": "c", "agents": {}})
    forged = dict(without(d, "signature"), node_id=stranger.node_id)
    forged["signature"] = stranger.key.sign(forged)
    with pytest.raises(PortableDecisionError, match="unknown node"):
        verify_portable_decision(forged, nodes["b"].peers)


# --- cross-org delegation journey + F3.3 local enforcement --------------------------------


def test_cross_org_delegation_enforced_locally(nodes):
    _, link = delegate(nodes)
    r = nodes["researcher"]
    allowed = nodes["b"].decide(r.request(capability="docs.read", verb="get", resource="docs/1", reach="internal", chain=[link]), PEP)
    assert allowed["decision"] == "allow"
    # B's own grant allows writing, but acme's delegation is capped by B's ceiling for acme.
    w = nodes["b"].decide(r.request(capability="docs.write", verb="update", resource="docs/1", reach="internal", chain=[link]), PEP)
    assert w["decision"] == "deny" and w["reason"] == "delegation intersection denied"
    c = nodes["b"].decide(r.request(capability="docs.read", verb="get", resource="docs/1", classification="confidential", reach="internal", chain=[link]), PEP)
    assert c["decision"] == "deny" and c["failed_axis"] == "classification"
    # Without the delegation, B's researcher acts under its own grant only.
    assert nodes["b"].decide(r.request(capability="docs.write", verb="update", resource="docs/1", reach="internal"), PEP)["decision"] == "allow"


def test_peer_authority_is_never_accepted_blindly(nodes):
    r = nodes["researcher"]
    # A delegation addressed to a different class does not cover the researcher.
    _, wrong = delegate(nodes, target="writer")
    assert nodes["b"].decide(r.request(capability="docs.read", verb="get", resource="d", reach="internal", chain=[wrong]), PEP)["reason"] == "delegation chain invalid"
    # A deny from A cannot be presented as a delegation.
    denied = nodes["a"].decide(nodes["planner"].request(capability="a2a.invoke", verb="invoke", resource="agent:researcher", reach="external"), PEP)
    assert denied["decision"] == "deny"
    link = {"decision_id": denied["decision_id"], "node_id": nodes["a"].node_id, "decision": denied, "agent_instance": r.instance}
    assert nodes["b"].decide(r.request(capability="docs.read", verb="get", resource="d", reach="internal", chain=[link]), PEP)["reason"] == "delegation chain invalid"
    # An allow edited to look like a delegation fails its signature.
    _, good = delegate(nodes)
    good["decision"] = dict(good["decision"], action={"capability": "a2a.invoke", "verb": "admin"})
    assert nodes["b"].decide(r.request(capability="docs.read", verb="get", resource="d", reach="internal", chain=[good]), PEP)["reason"] == "delegation chain invalid"


# --- F3.1 cross-node identity via signed cards ----------------------------------------------


def card_req(agent, card, capability, verb, resource="d", classification="internal"):
    from aab.models import DecideRequest

    return DecideRequest.model_validate(
        {
            "principal": {
                "agent_class": agent.agent_class,
                "agent_version": agent.version,
                "agent_instance": agent.instance,
                "identity": {"scheme": "agent-card", "subject": agent.did, "proof": agent.proof(), "card": card},
            },
            "action": {"capability": capability, "verb": verb},
            "resource": {"id": resource, "classification": classification},
            "context": {"reach": "internal"},
            "surface": "a2a",
        }
    )


def test_cross_node_identity_via_published_card(nodes):
    cards = nodes["fa"].published_cards()
    planner_card = next(c for c in cards if c["agent_key"] == nodes["planner"].did)
    assert planner_card["issuer"] == nodes["a"].node_id and planner_card["agent_version"] == VERSION
    b = nodes["b"]
    assert b.decide(card_req(nodes["planner"], planner_card, "docs.read", "get"), PEP)["decision"] == "allow"
    # B's grant for acme's planner is capped by B's ceiling for acme.
    assert b.decide(card_req(nodes["planner"], planner_card, "docs.read", "get", classification="confidential"), PEP)["decision"] == "deny"


def test_card_tamper_and_spoof_rejected(nodes):
    p = nodes["planner"]
    good = next(c for c in nodes["fa"].published_cards() if c["agent_key"] == p.did)
    tampered = dict(good, capabilities=["*"])
    rogue = issue_card(SigningKey.generate(), agent_class="planner", agent_key=p.did, agent_version=VERSION)
    impostor = Agent("planner")  # holds a different key than the card names
    for card, agent in ((tampered, p), (rogue, p), (good, impostor)):
        r = nodes["b"].decide(card_req(agent, card, "docs.read", "get"), PEP)
        assert r["decision"] == "deny" and r["reason"] == "identity not verified"


# --- F3.4 discovery -------------------------------------------------------------------------


def _bridge(apps):
    clients = {host: TestClient(app) for host, app in apps.items()}

    def handler(request: httpx.Request) -> httpx.Response:
        c = clients[request.url.host]
        r = c.get(request.url.path)
        return httpx.Response(r.status_code, content=r.content, headers={"content-type": "application/json"})

    return httpx.MockTransport(handler)


def test_discovery_of_signed_cards(nodes):
    app_a = create_app(nodes["a"], STORE, extra_routers=(federation_router(nodes["a"]),))
    doc = TestClient(app_a).get("/.well-known/aab-node.json").json()
    assert {c["agent_key"] for c in doc["cards"]} == {nodes["planner"].did}
    app_b = create_app(nodes["b"], STORE, extra_routers=(federation_router(nodes["b"], transport=_bridge({"acme.example": app_a})),))
    cb = TestClient(app_b)
    assert cb.post("/v1/federation/discover", headers=OP).json()["peers"]["acme"] == {"accepted": 1, "quarantined": 0}
    found = cb.get("/v1/federation/directory", params={"capability": "a2a.invoke"}, headers=OP).json()["agents"]
    assert [f["card"]["agent_class"] for f in found] == ["planner"] and found[0]["peer"] == "acme"
    assert cb.get("/v1/federation/directory").status_code == 401


def test_unknown_unsigned_and_foreign_cards_quarantined(nodes):
    fb, a = nodes["fb"], nodes["a"]
    cards = nodes["fa"].published_cards()
    foreign = issue_card(SigningKey.generate(), agent_class="planner", agent_key=Agent("x").did)  # A vouching for someone else's card
    unsigned = without(issue_card(a.key, agent_class="planner", agent_key=Agent("y").did), "signature")
    expired = issue_card(a.key, agent_class="planner", agent_key=Agent("z").did, lifetime=timedelta(seconds=-5))

    def signed_doc(key, cards):
        body = {"type": "aab-node", "node_id": key.did, "kid": key.kid, "public_key": key.public_b64u, "version": "x", "cards": cards}
        body["signature"] = key.sign(body)
        return body

    assert fb.ingest(signed_doc(a.key, cards + [foreign, unsigned, expired])) == {"accepted": 1, "quarantined": 3}
    reasons = [q["reason"] for q in fb.quarantine]
    assert "card: untrusted issuer" in reasons and "card: unsigned" in reasons and "card: card expired" in reasons
    # A document from a node nobody pinned.
    assert fb.ingest(signed_doc(SigningKey.generate(), cards))["quarantined"] == 1
    # A pinned node's document with a card slipped in after signing.
    doc = signed_doc(a.key, cards)
    doc["cards"] = doc["cards"] + [foreign]
    assert fb.ingest(doc) == {"accepted": 0, "quarantined": 1}
    assert fb.quarantine[-1]["reason"] == "node document signature does not verify"
    recorded = [r for r in nodes["b"].ledger.iter_kind("observation") if r["action"] == {"capability": "aab.federation", "verb": "quarantine"}]
    assert len(recorded) == 5
    assert [f["card"]["agent_key"] for f in fb.find()] == [nodes["planner"].did]


# --- reputation -------------------------------------------------------------------------------


def researcher_at_a(n):
    """The partner's researcher, presenting the partner's card to A."""
    card = next(c for c in n["fb"].published_cards() if c["agent_key"] == n["researcher"].did)
    return n["a"].decide(card_req(n["researcher"], card, "reports.submit", "create"), PEP)


def test_reputation_gates_engagement(nodes):
    a, fa = nodes["a"], nodes["fa"]
    subject = nodes["researcher"].did
    first = researcher_at_a(nodes)
    assert first["decision"] == "allow" and fa.reputation.score(subject) == 0.5
    # A records two bad interactions, each backed by one of its own decisions.
    fa.submit_report(make_report(a.key, subject=subject, decision=first, outcome="negative", reason="spam"))
    second = researcher_at_a(nodes)
    fa.submit_report(make_report(a.key, subject=subject, decision=second, outcome="negative"))
    assert fa.reputation.score(subject) == pytest.approx(0.25)
    r = researcher_at_a(nodes)
    assert r["decision"] == "deny" and r["reason"] == "reputation below threshold"
    # The partner vouches (weight = A's trust in the partner, 0.5) with its own decision about its agent.
    b_dec = nodes["b"].decide(nodes["researcher"].request(capability="docs.read", verb="get", resource="d", reach="internal"), PEP)
    fa.submit_report(make_report(nodes["kb"], subject=subject, decision=b_dec, outcome="positive"))
    assert fa.reputation.score(subject) == pytest.approx(1.5 / 4.5)
    # Scores rebuild from the ledger.
    fresh = ControlPlane(a.policy_path, a.ledger, a.key, a.broker)
    assert Federation(fresh).reputation.score(subject) == pytest.approx(1.5 / 4.5)


def test_reports_need_real_evidence_and_respect_quota(nodes):
    a, fa, kb = nodes["a"], nodes["fa"], nodes["kb"]
    subject = nodes["researcher"].did
    b_dec = nodes["b"].decide(nodes["researcher"].request(capability="docs.read", verb="get", resource="d", reach="internal"), PEP)
    a_dec = researcher_at_a(nodes)
    cases = [
        (make_report(kb, subject=subject, decision=a_dec, outcome="negative"), "issued by the reporter"),
        (make_report(kb, subject=nodes["planner"].did, decision=b_dec, outcome="negative"), "different subject"),
        (make_report(SigningKey.generate(), subject=subject, decision=b_dec, outcome="negative"), "not a pinned peer"),
        (dict(make_report(kb, subject=subject, decision=b_dec, outcome="negative"), outcome="positive"), "signature"),
        (make_report(kb, subject=subject, decision=dict(b_dec, decision="deny"), outcome="negative"), "evidence"),
        (make_report(kb, subject=subject, decision=b_dec, outcome="negative", now=datetime.now(timezone.utc) - timedelta(days=40)), "too old"),
    ]
    for report, why in cases:
        with pytest.raises(FederationError, match=why):
            fa.submit_report(report)
    fa.submit_report(make_report(kb, subject=subject, decision=b_dec, outcome="negative"))
    with pytest.raises(FederationError, match="already been reported"):
        fa.submit_report(make_report(kb, subject=subject, decision=b_dec, outcome="negative"))
    # Quota: 3 per reporter per day (one used above).
    for i in range(2):
        d = nodes["b"].decide(nodes["researcher"].request(capability="docs.read", verb="get", resource=f"d{i}", reach="internal"), PEP)
        fa.submit_report(make_report(kb, subject=subject, decision=d, outcome="negative"))
    d = nodes["b"].decide(nodes["researcher"].request(capability="docs.read", verb="get", resource="d9", reach="internal"), PEP)
    with pytest.raises(FederationError, match="quota"):
        fa.submit_report(make_report(kb, subject=subject, decision=d, outcome="negative"))


def test_report_endpoint(nodes):
    client = TestClient(create_app(nodes["a"], STORE, extra_routers=(federation_router(nodes["a"]),)))
    b_dec = nodes["b"].decide(nodes["researcher"].request(capability="docs.read", verb="get", resource="d", reach="internal"), PEP)
    rep = make_report(nodes["kb"], subject=nodes["researcher"].did, decision=b_dec, outcome="positive")
    r = client.post("/v1/federation/reports", content=json.dumps(rep))
    assert r.status_code == 200, r.text
    assert r.json()["positive_weight"] == 0.5
    assert client.post("/v1/federation/reports", content=json.dumps(rep)).status_code == 422
    assert client.post("/v1/federation/reports", content=b"x" * 40000).status_code == 413
    assert client.get("/v1/federation/reputation", params={"subject": nodes["researcher"].did}, headers=OP).json()["score"] == pytest.approx(1.5 / 2.5)


# --- F3.5 cross-node evidence -----------------------------------------------------------------


def test_interaction_reconstructable_from_both_ledgers(nodes):
    a_dec, link = delegate(nodes)
    r = nodes["researcher"]
    b_dec = nodes["b"].decide(r.request(capability="docs.read", verb="get", resource="docs/1", reach="internal", chain=[link]), PEP)
    trails = {nodes["a"].node_id: list(nodes["a"].ledger.iter_all()), nodes["b"].node_id: list(nodes["b"].ledger.iter_all())}
    out = reconstruct(trails, b_dec["decision_id"])
    assert out["root"] == a_dec["decision_id"] and out["missing"] == []
    assert [(s["node_id"], s["decision_id"]) for s in out["steps"]] == [(nodes["a"].node_id, a_dec["decision_id"]), (nodes["b"].node_id, b_dec["decision_id"])]
    assert out["steps"][1]["parent"] == a_dec["decision_id"]
    # Starting from A's side finds B's half too.
    assert len(reconstruct(trails, a_dec["decision_id"])["steps"]) == 2
    # Only B's ledger: the gap is named, not papered over.
    only_b = reconstruct({nodes["b"].node_id: trails[nodes["b"].node_id]}, b_dec["decision_id"])
    assert only_b["missing"] == [a_dec["decision_id"]]
    # A doctored export is refused.
    bad = [dict(x) for x in trails[nodes["a"].node_id]]
    bad[-1]["decision"] = "deny"
    with pytest.raises(FederationError, match="does not verify"):
        reconstruct({nodes["a"].node_id: bad, nodes["b"].node_id: trails[nodes["b"].node_id]}, b_dec["decision_id"])


# --- step order: parents before children, whatever the clock says ------------------

TS = "2026-12-10T12:00:00.000Z"
BEHIND = "2026-12-10T11:59:59.000Z"  # a node whose clock runs a second slow


def _dcn(tail: str) -> str:
    """A decision id in one fixed millisecond: ids differ only in the random part."""
    return "dcn_01M9GV1N5B" + tail * 16


@pytest.fixture
def ledgers(tmp_path):
    out = {n: Ledger(tmp_path / f"{n}.db", SigningKey.generate()) for n in ("a", "b", "c")}
    yield out
    for led in out.values():
        led.close()


def _did(led) -> str:
    return led.key.did


def _record(led, did, chain=(), on=(), ts=TS):
    """Append a decision whose delegation chain is ``chain`` (oldest first), recorded on the nodes ``on``."""
    body = {"decision_id": did, "ts": ts, "decision": "allow", "delegation_chain": list(chain), "delegation_nodes": [_did(x) for x in on]}
    led.append("decision", body)


def _trails(ledgers):
    return {_did(led): list(led.iter_all()) for led in ledgers.values()}


def _assert_parents_first(steps):
    pos = {s["decision_id"]: i for i, s in enumerate(steps)}
    for s in steps:
        if s["parent"] in pos:
            assert pos[s["parent"]] < pos[s["decision_id"]], f"{s['decision_id']} sorted before its parent {s['parent']}"


def test_same_millisecond_child_sorts_after_parent(ledgers):
    # The child's random ULID part sorts before the parent's and both carry the same
    # ts, so a plain (ts, decision_id) sort puts the child first.
    a, b = ledgers["a"], ledgers["b"]
    parent, child = _dcn("Z"), _dcn("0")
    assert child < parent
    _record(a, parent)
    _record(b, child, [parent], [a])
    trails = _trails(ledgers)
    for start in (child, parent):
        out = reconstruct(trails, start)
        assert out["root"] == parent and out["missing"] == []
        assert [(s["node_id"], s["decision_id"]) for s in out["steps"]] == [(_did(a), parent), (_did(b), child)]
        assert out["steps"][1]["parent"] == parent


def test_multi_branch_tree_is_causal_and_deterministic(ledgers):
    # root -> c1 -> {g1, g2} and root -> c2 -> g3, over three nodes. Descendants get ids
    # that sort before their ancestors, and node c's clock is behind.
    a, b, c = ledgers["a"], ledgers["b"], ledgers["c"]
    root, c1, c2, g1, g2, g3 = _dcn("Z"), _dcn("M"), _dcn("1"), _dcn("0"), _dcn("N"), _dcn("2")
    _record(a, root)
    _record(b, c1, [root], [a])
    _record(a, c2, [root], [a])
    _record(b, g1, [root, c1], [a, b])
    _record(c, g2, [root, c1], [a, b], ts=BEHIND)
    _record(c, g3, [root, c2], [a, a], ts=BEHIND)
    trails = _trails(ledgers)
    # Ready steps go by (ts, id): c2 before c1, so g3 (c2's child, earlier ts) also comes
    # before c1; once c1 is placed, g2 (earlier ts) comes before g1.
    expected = [root, c2, g3, c1, g2, g1]
    for start in expected:  # the same tree in the same order, from any step
        out = reconstruct(trails, start)
        assert out["root"] == root and out["missing"] == []
        assert [s["decision_id"] for s in out["steps"]] == expected
        _assert_parents_first(out["steps"])
    nodes = {s["decision_id"]: s["node_id"] for s in reconstruct(trails, g1)["steps"]}
    assert nodes == {root: _did(a), c1: _did(b), c2: _did(a), g1: _did(b), g2: _did(c), g3: _did(c)}


def test_subtree_with_missing_root_orders_from_the_gap(ledgers):
    # Without node a's ledger the root is gone: c1 is the root of what is left, the gap
    # is named, and c1's children still follow it.
    a, b, c = ledgers["a"], ledgers["b"], ledgers["c"]
    root, c1, g1, g2 = _dcn("Z"), _dcn("M"), _dcn("0"), _dcn("N")
    _record(a, root)
    _record(b, c1, [root], [a])
    _record(b, g1, [root, c1], [a, b])
    _record(c, g2, [root, c1], [a, b], ts=BEHIND)
    trails = _trails({"b": b, "c": c})
    for start in (g1, g2, c1):
        out = reconstruct(trails, start)
        assert out["root"] == c1 and out["missing"] == [root]
        assert [s["decision_id"] for s in out["steps"]] == [c1, g2, g1]
        assert out["steps"][0]["parent"] == root  # the missing parent is still named on its step
