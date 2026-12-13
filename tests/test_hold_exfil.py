"""Exfiltration holds through the broker: the hold check tells AgentXDR how
sensitive the data is and whether its destination is trusted, from the policy's
``detection`` section, so AgentXDR's exfiltration rule (sensitive or secret data
to an untrusted sink) can hold the call."""

from __future__ import annotations

import httpx
import pytest

from aab.detection import UNAVAILABLE, HoldAdvisor, hold_event
from aab.policy import PolicyError, parse_policy
from helpers import PEP, Agent, base_policy, make_plane

GRANT = {"capabilities": {"db.read": ["get"]}, "ceiling": "restricted",
         "reach": ["internal", "web:*.example.com", "email:partner.example"]}


@pytest.fixture
def agent():
    return Agent("billing")


def policy(agent, **top):
    return parse_policy(base_policy(agent, grant=GRANT, classification_levels=["public", "internal", "confidential", "restricted"], **top))


# -- policy ------------------------------------------------------------------

def test_detection_defaults(agent):
    d = policy(agent).detection
    assert d.trusted_reach == ("internal",)
    assert d.sensitivity == {"public": "public", "internal": "internal", "confidential": "sensitive", "restricted": "secret"}


def test_detection_settings_are_read(agent):
    d = policy(agent, detection={"trusted_reach": ["internal", "web:*.example.com"],
                                 "sensitivity": {"restricted": "secret"}}).detection
    assert d.trusted_reach == ("internal", "web:*.example.com") and d.sensitivity == {"restricted": "secret"}


@pytest.mark.parametrize("detection, match", [
    ({"trusted_reach": "internal"}, "list of reach patterns"),
    ({"trusted_reach": ["web:*"]}, "detection.trusted_reach"),
    ({"sensitivity": {"top-secret": "secret"}}, "not one of classification_levels"),
    ({"sensitivity": {"restricted": "classified"}}, "must be one of"),
    ({"sensitivity": ["restricted"]}, "must map"),
    ({"sinks": []}, "unknown key"),
])
def test_bad_detection_settings_are_refused(agent, detection, match):
    with pytest.raises(PolicyError, match=match):
        policy(agent, detection=detection)


# -- what is sent --------------------------------------------------------------

def payload(agent, detection=None, **kw):
    return hold_event(agent.request(**kw), "d", detection)["payload"]


def test_sink_trust_from_trusted_reach(agent):
    d = policy(agent, detection={"trusted_reach": ["internal", "web:*.example.com"]}).detection
    assert payload(agent, d, reach="internal")["sink_trust"] == "trusted"
    assert payload(agent, d, reach="web:docs.example.com")["sink_trust"] == "trusted"
    assert payload(agent, d, reach="email:partner.example")["sink_trust"] == "untrusted"
    assert payload(agent, d, reach="web:example.com.evil.test")["sink_trust"] == "untrusted"
    assert "sink_trust" not in payload(agent, d, reach=None)


def test_a_malformed_reach_is_untrusted(agent):
    assert payload(agent, policy(agent).detection, reach="not a reach")["sink_trust"] == "untrusted"


def test_sensitivity_is_mapped_by_policy(agent):
    d = policy(agent).detection
    assert payload(agent, d, classification="restricted")["data_sensitivity"] == "secret"
    assert payload(agent, d, classification="confidential")["data_sensitivity"] == "sensitive"
    custom = policy(agent, detection={"sensitivity": {"restricted": "secret"}}).detection
    assert "data_sensitivity" not in payload(agent, custom, classification="confidential")


# -- through the engine ----------------------------------------------------------

class FakeXdr:
    """Answers the way AgentXDR's rule does: hold on sensitive/secret to an untrusted sink."""

    def __init__(self, down=False):
        self.down, self.events = down, []

    def __call__(self, request):
        if self.down:
            raise httpx.ConnectError("refused", request=request)
        import json
        ev = json.loads(request.content)
        self.events.append(ev)
        p = ev["payload"]
        exfil = p.get("sink_trust") == "untrusted" and p.get("data_sensitivity") in ("sensitive", "secret")
        return httpx.Response(200, json={"disposition": {"action": "hold" if exfil else "allow",
                                                         "reasons": ["exfiltration"] if exfil else []}})


def plane_with(tmp_path, agent, fake):
    plane = make_plane(tmp_path, base_policy(agent, grant=GRANT,
                                             classification_levels=["public", "internal", "confidential", "restricted"]))
    plane.hold_advisor = HoldAdvisor("http://xdr.test", client=httpx.Client(transport=httpx.MockTransport(fake)))
    return plane


def test_secret_data_to_an_untrusted_sink_is_held(tmp_path, agent):
    plane = plane_with(tmp_path, agent, FakeXdr())
    r = plane.decide(agent.request(classification="restricted", reach="email:partner.example", consequence="read_only"), PEP)
    assert r["decision"] == "escalate" and r["reason"] == "held for a verdict"
    ok = plane.decide(agent.request(classification="restricted", reach="internal", consequence="read_only"), PEP)
    assert ok["decision"] == "allow"


def test_exfiltration_shape_fails_closed_when_agentxdr_is_down(tmp_path, agent):
    plane = plane_with(tmp_path, agent, FakeXdr(down=True))
    held = plane.decide(agent.request(classification="restricted", reach="email:partner.example", consequence="read_only"), PEP)
    assert held["decision"] == "escalate"
    # Same label, trusted sink or non-sensitive data: read_only still fails open.
    assert plane.decide(agent.request(classification="restricted", reach="internal", consequence="read_only"), PEP)["decision"] == "allow"
    assert plane.decide(agent.request(classification="internal", reach="email:partner.example", consequence="read_only"), PEP)["decision"] == "allow"
    rec = [r for r in plane.ledger.iter_kind("decision")][-1]
    assert rec["hold"]["reasons"] == [UNAVAILABLE]


def test_decision_record_carries_the_data_flow_sent(tmp_path, agent):
    plane = plane_with(tmp_path, agent, FakeXdr())
    plane.decide(agent.request(classification="restricted", reach="email:partner.example", consequence="read_only"), PEP)
    hold = [r for r in plane.ledger.iter_kind("decision")][-1]["hold"]
    assert hold == {"hold": True, "reasons": ["exfiltration"], "error": None,
                    "sink_trust": "untrusted", "data_sensitivity": "secret"}


def test_the_check_goes_to_agentxdr_check_endpoint(tmp_path, agent):
    fake = FakeXdr()
    plane = plane_with(tmp_path, agent, fake)
    plane.decide(agent.request(), PEP)
    assert plane.hold_advisor.url == "http://xdr.test/v1/check" and len(fake.events) == 1
