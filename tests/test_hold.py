"""AgentXDR hold check (DEC-07): a call AgentXDR holds waits for a human verdict.

AgentXDR is faked at the HTTP layer in the shape its ``POST /v1/check``
answers (``{"record_id", "detections", "alert", "disposition": {...}}``).
"""

from __future__ import annotations

import json

import httpx
import pytest

from aab.detection import UNAVAILABLE, HoldAdvisor, advisor_from_env, hold_event
from aab.models import request_digest_body, request_fingerprint
from helpers import PEP, Agent, base_policy, make_plane


# What the default test request (reach internal, classification internal) sends about its data flow.
SENT = {"sink_trust": "trusted", "data_sensitivity": "internal"}


class FakeXdr:
    def __init__(self, action="hold", reasons=("unlabeled_tool_call",), status=200, body=None, down=False):
        self.action, self.reasons, self.status, self.body, self.down = action, list(reasons), status, body, down
        self.events: list[dict] = []
        self.headers: list[httpx.Headers] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        if self.down:
            raise httpx.ConnectError("refused", request=request)
        assert request.url.path == "/v1/check"
        self.events.append(json.loads(request.content))
        self.headers.append(request.headers)
        if self.body is not None:
            return httpx.Response(self.status, content=self.body)
        disposition = {"action": self.action, "mode": "enforce", "inline": True,
                       "would_hold": bool(self.reasons), "reasons": self.reasons}
        return httpx.Response(self.status, json={"record_id": "r1", "detections": [], "alert": False,
                                                 "disposition": disposition})


def advisor(fake: FakeXdr, token="xdr-token") -> HoldAdvisor:
    return HoldAdvisor("http://xdr.test/", token, client=httpx.Client(transport=httpx.MockTransport(fake)))


@pytest.fixture
def agent():
    return Agent("billing")


def plane_with(tmp_path, agent, fake, mode="enforce", **top):
    plane = make_plane(tmp_path, base_policy(agent, mode=mode, **top))
    plane.hold_advisor = advisor(fake)
    return plane


def last_decision(plane):
    return [r for r in plane.ledger.iter_kind("decision")][-1]


# -- held calls wait for a verdict -----------------------------------------

def test_held_call_escalates_for_a_verdict(tmp_path, agent):
    fake = FakeXdr()
    plane = plane_with(tmp_path, agent, fake)
    r = plane.decide(agent.request(), PEP)
    assert r["decision"] == "escalate" and r["reason"] == "held for a verdict"
    assert r["failed_axis"] == "detection" and r["escalation_id"] and r["obligations"] == []
    esc = plane.ledger.get_escalation(r["escalation_id"])
    assert esc["status"] == "pending" and "unlabeled_tool_call" in esc["summary"]["why"]
    rec = last_decision(plane)
    assert rec["hold"] == {"hold": True, "reasons": ["unlabeled_tool_call"], "error": None, **SENT}
    assert fake.headers[0]["authorization"] == "Bearer xdr-token"


def test_human_approval_releases_the_held_call_once(tmp_path, agent):
    plane = plane_with(tmp_path, agent, FakeXdr())
    r = plane.decide(agent.request(), PEP)
    plane.decide_escalation(r["escalation_id"], approve=True, actor="alice")
    ok = plane.decide(agent.request(approval_id=r["escalation_id"]), PEP)
    assert ok["decision"] == "allow" and ok["reason"] == "approved by human"
    again = plane.decide(agent.request(approval_id=r["escalation_id"]), PEP)
    assert again["decision"] == "deny" and again["reason"] == "approval not valid for this request"


def test_rejected_hold_never_proceeds(tmp_path, agent):
    plane = plane_with(tmp_path, agent, FakeXdr())
    r = plane.decide(agent.request(), PEP)
    plane.decide_escalation(r["escalation_id"], approve=False, actor="alice")
    assert plane.decide(agent.request(approval_id=r["escalation_id"]), PEP)["decision"] == "deny"


def test_allow_from_agentxdr_lets_the_call_through(tmp_path, agent):
    plane = plane_with(tmp_path, agent, FakeXdr(action="allow", reasons=()))
    r = plane.decide(agent.request(), PEP)
    assert r["decision"] == "allow" and r["escalation_id"] is None
    assert last_decision(plane)["hold"] == {"hold": False, "reasons": [], "error": None, **SENT}


def test_a_policy_deny_stays_a_deny_when_held(tmp_path, agent):
    plane = plane_with(tmp_path, agent, FakeXdr())
    r = plane.decide(agent.request(capability="db.drop", verb="drop"), PEP)
    assert r["decision"] == "deny" and r["failed_axis"] == "capability"


def test_a_policy_escalation_keeps_its_own_reason(tmp_path, agent):
    grant = {"capabilities": {"db.read": ["get"]}, "ceiling": "internal", "reach": ["internal"],
             "escalate": {"capabilities": {"db.delete": ["delete"]}}}
    plane = make_plane(tmp_path, base_policy(agent, grant=grant))
    plane.hold_advisor = advisor(FakeXdr())
    r = plane.decide(agent.request(capability="db.delete", verb="delete"), PEP)
    assert r["decision"] == "escalate" and r["failed_axis"] == "capability"


def test_identity_failure_is_denied_without_asking_agentxdr(tmp_path, agent):
    fake = FakeXdr()
    plane = plane_with(tmp_path, agent, fake)
    stranger = Agent("billing", instance=agent.instance)  # same class, key not enrolled
    r = plane.decide(stranger.request(), PEP)
    assert r["decision"] == "deny" and fake.events == []


def test_observe_mode_records_the_hold_as_would_be(tmp_path, agent):
    plane = plane_with(tmp_path, agent, FakeXdr(), mode="observe")
    r = plane.decide(agent.request(), PEP)
    assert r["decision"] == "allow" and r["would_be"] == "escalate" and r["escalation_id"] is None


# -- fail closed -----------------------------------------------------------

@pytest.mark.parametrize("fake", [
    FakeXdr(down=True),
    FakeXdr(status=500),
    FakeXdr(status=401),
    FakeXdr(body=b'{"record_id": "r1", "detections": []}'),   # AgentXDR before holds existed
    FakeXdr(body=b"not json"),
    FakeXdr(body=b"[1, 2]"),
    FakeXdr(body=b'{"disposition": {"action": "maybe"}}'),
], ids=["down", "500", "401", "no-disposition", "not-json", "not-object", "bad-action"])
def test_agentxdr_unanswerable_fails_closed(tmp_path, agent, fake):
    plane = plane_with(tmp_path, agent, fake)
    r = plane.decide(agent.request(), PEP)
    assert r["decision"] == "escalate" and r["reason"] == "held for a verdict"
    hold = last_decision(plane)["hold"]
    assert hold["hold"] is True and hold["reasons"] == [UNAVAILABLE] and hold["error"]
    assert plane.hold_advisor.counters["unavailable"] == 1


@pytest.mark.parametrize("label", ["read_only", "reversible"])
def test_agentxdr_down_fails_open_for_a_labeled_read_only_or_reversible_call(tmp_path, agent, label):
    plane = plane_with(tmp_path, agent, FakeXdr(down=True))
    r = plane.decide(agent.request(consequence=label), PEP)
    assert r["decision"] == "allow"
    assert last_decision(plane)["hold"] == {"hold": False, "reasons": [UNAVAILABLE], "error": "ConnectError", **SENT}


@pytest.mark.parametrize("context", [{"consequence": "irreversible"}, {"consequence": "financial"},
                                     {"consequence": "read_only", "amount": "5.00", "currency": "USD"}],
                         ids=["irreversible", "financial", "amount-overrides-read-only"])
def test_agentxdr_down_fails_closed_for_consequential_calls(tmp_path, agent, context):
    plane = plane_with(tmp_path, agent, FakeXdr(down=True),
                       grant={"capabilities": {"db.read": ["get"]}, "ceiling": "internal", "reach": ["internal"],
                              "budget": {"limit": "100.00", "currency": "USD", "period": "day"}})
    r = plane.decide(agent.request(**context), PEP)
    assert r["decision"] == "escalate", r


def test_timeout_fails_closed(tmp_path, agent):
    def slow(request):
        raise httpx.ReadTimeout("slow", request=request)
    plane = make_plane(tmp_path, base_policy(agent))
    plane.hold_advisor = HoldAdvisor("http://xdr.test", client=httpx.Client(transport=httpx.MockTransport(slow)))
    assert plane.decide(agent.request(), PEP)["decision"] == "escalate"


def test_without_the_hold_check_nothing_changes(tmp_path, agent):
    plane = make_plane(tmp_path, base_policy(agent))
    r = plane.decide(agent.request(), PEP)
    assert r["decision"] == "allow" and "hold" not in last_decision(plane)


# -- what is sent ----------------------------------------------------------

def test_event_is_metadata_only_in_the_router_shape(agent):
    req = agent.request(resource="orders/secret-id-42", reach="web:pay.example.com", tainted=True)
    ev = hold_event(req, "dcn_1")
    assert set(ev) == {"category", "type", "source", "timestamp", "correlation_id", "payload"}
    assert ev["source"] == "authz-broker" and ev["correlation_id"] == f"aab:{agent.instance}"
    p = ev["payload"]
    assert p == {"kind": "tool_call", "span_id": "dcn_1", "tool": "get", "agent_id": agent.instance,
                 "token_id": "dcn_1", "scope": "get", "origin": "tool_content", "data_sensitivity": "internal",
                 "sink_trust": "untrusted"}
    blob = json.dumps(ev)
    assert "secret-id-42" not in blob and "pay.example.com" not in blob and "proof" not in blob


def test_consequence_label_is_sent_and_an_amount_makes_it_financial(agent):
    assert hold_event(agent.request(consequence="irreversible"), "d")["payload"]["consequence"] == "irreversible"
    req = agent.request(consequence="read_only", amount="10.00", currency="USD")
    assert hold_event(req, "d")["payload"]["consequence"] == "financial"
    assert "consequence" not in hold_event(agent.request(), "d")["payload"]


def test_unknown_classification_is_not_sent_as_sensitivity(agent):
    assert "data_sensitivity" not in hold_event(agent.request(classification="confidential"), "d")["payload"]


def test_unknown_consequence_value_is_refused(agent):
    with pytest.raises(ValueError):
        agent.request(consequence="catastrophic")


def test_unset_consequence_leaves_digest_and_fingerprint_unchanged(agent):
    req = agent.request()
    assert "consequence" not in request_digest_body(req)["context"]
    assert "consequence" not in request_fingerprint(req)
    labeled = agent.request(consequence="irreversible")
    assert request_fingerprint(labeled)["consequence"] == "irreversible"
    assert request_digest_body(labeled)["context"]["consequence"] == "irreversible"


def test_approval_is_bound_to_the_consequence_label(tmp_path, agent):
    plane = plane_with(tmp_path, agent, FakeXdr(reasons=("irreversible",)))
    r = plane.decide(agent.request(consequence="irreversible"), PEP)
    plane.decide_escalation(r["escalation_id"], approve=True, actor="alice")
    relabeled = plane.decide(agent.request(consequence="read_only", approval_id=r["escalation_id"]), PEP)
    assert relabeled["decision"] == "deny"


def test_labeled_request_records_its_consequence(tmp_path, agent):
    plane = plane_with(tmp_path, agent, FakeXdr(action="allow", reasons=()))
    plane.decide(agent.request(consequence="reversible"), PEP)
    assert last_decision(plane)["context"]["consequence"] == "reversible"
    plane.decide(agent.request(), PEP)
    assert "consequence" not in last_decision(plane)["context"]


def test_advisor_from_env(monkeypatch):
    monkeypatch.delenv("AAB_AGENTXDR_URL", raising=False)
    assert advisor_from_env() is None
    monkeypatch.setenv("AAB_AGENTXDR_URL", "http://127.0.0.1:8701")
    monkeypatch.setenv("AAB_AGENTXDR_TOKEN", "t")
    a = advisor_from_env()
    assert a is not None and a.url == "http://127.0.0.1:8701/v1/check"
