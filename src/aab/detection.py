"""Inline hold check against AgentXDR (DEC-07; AgentXDR PRD response ADR).

AgentXDR is the brain and the broker is the hand: for each decision the broker
asks AgentXDR, before it answers, whether this call must wait for a verdict.
AgentXDR (main after its PR 2, unreleased; enforce mode) answers ``hold`` for an unlabeled tool call,
an irreversible or financial step, or an exfiltration detection. A held call
that policy would allow becomes ``escalate``: it waits for the human verdict
on the broker's existing escalation surface (``/v1/escalations``), and the
agent re-submits with ``context.approval_id`` once a human approves.

Off unless ``AAB_AGENTXDR_URL`` is set. When it is set and AgentXDR cannot
answer (unreachable, slow past the timeout, an error status, or an answer
without a disposition, as from a release before holds existed), the fail
stance follows the consequence class, as the ADR sets it: an unlabeled,
irreversible or financial call is held (fail-closed; an unanswerable "may this
proceed?" is never a yes for those), and a call labeled ``read_only`` or
``reversible`` proceeds (fail-open, out-of-band). Either way the outage is
recorded on the decision as ``agentxdr_unavailable`` with the error class.

Where: AgentXDR's ``POST /v1/check``, which answers the hold question without
recording a step. AgentXDR records the decision once, when it reads it from
this broker's feed; the decision record's ``hold`` field carries what was sent
about the data flow (sink trust, sensitivity), so AgentXDR's detection on that
record sees it too.

What is sent: the event-router wire shape, with metadata only: agent instance, verb, decision id, origin from
``context.tainted``, consequence class, the data sensitivity (the resource's
classification mapped by the policy's ``detection.sensitivity``) and the sink
trust (``trusted`` when ``context.reach`` matches a ``detection.trusted_reach``
pattern, else ``untrusted``; not sent without a reach). Those last two are what
AgentXDR's exfiltration rule reads: sensitive or secret data to an untrusted
sink. No proof, no resource id, no reach value, no amount value.

A call of that exfiltration shape is also held when AgentXDR cannot answer,
whatever its consequence label: the ADR makes exfiltration inline and
fail-closed.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Optional

import httpx

from .grant import normalize_reach, reach_matches
from .ledger import now_iso
from .logsafe import get_logger
from .models import DecideRequest
from .policy import DetectionSettings

logger = get_logger(__name__)

# AgentXDR's Sensitivity enum. Without policy settings, only these labels are sent.
SENSITIVITIES = frozenset({"public", "internal", "sensitive", "secret"})
EXFIL_SENSITIVITIES = frozenset({"sensitive", "secret"})
UNAVAILABLE = "agentxdr_unavailable"
# Labeled classes that proceed when AgentXDR cannot answer (fail-open).
FAIL_OPEN = frozenset({"read_only", "reversible"})


@dataclass
class HoldVerdict:
    hold: bool
    reasons: list[str] = field(default_factory=list)  # AgentXDR's fixed reason codes, or UNAVAILABLE
    error: Optional[str] = None                      # error class only, never a body
    sink_trust: Optional[str] = None                 # what was sent, recorded on the decision
    data_sensitivity: Optional[str] = None

    def record(self) -> dict:
        return {"hold": self.hold, "reasons": self.reasons, "error": self.error,
                "sink_trust": self.sink_trust, "data_sensitivity": self.data_sensitivity}

    @property
    def detail(self) -> str:
        return "agentxdr: " + ", ".join(self.reasons or ["hold"]) + (f" ({self.error})" if self.error else "")


def consequence_of(req: DecideRequest) -> Optional[str]:
    """The consequence class sent to AgentXDR: an amount always makes it financial."""
    if req.context.amount is not None:
        return "financial"
    return req.context.consequence


def sensitivity_of(req: DecideRequest, detection: Optional[DetectionSettings]) -> Optional[str]:
    label = req.resource.classification
    if detection is None:
        return label if label in SENSITIVITIES else None
    return detection.sensitivity.get(label)


def sink_trust_of(req: DecideRequest, detection: Optional[DetectionSettings]) -> Optional[str]:
    """``trusted`` when the reach matches a trusted pattern, ``untrusted`` otherwise; None without a reach.

    A reach that does not normalize (malformed, or a pattern) is untrusted.
    """
    if req.context.reach is None:
        return None
    reach = normalize_reach(req.context.reach)
    patterns = detection.trusted_reach if detection is not None else ("internal",)
    if reach is not None and any(reach_matches(p, reach) for p in patterns):
        return "trusted"
    return "untrusted"


def exfiltration_shaped(req: DecideRequest, detection: Optional[DetectionSettings]) -> bool:
    return sink_trust_of(req, detection) == "untrusted" and sensitivity_of(req, detection) in EXFIL_SENSITIVITIES


def hold_event(req: DecideRequest, decision_id: str, detection: Optional[DetectionSettings] = None) -> dict:
    instance = req.principal.agent_instance
    payload: dict = {
        "kind": "tool_call",
        "span_id": decision_id,
        "tool": req.action.verb,
        "agent_id": instance,
        "token_id": decision_id,
        "scope": req.action.verb,
        "origin": "tool_content" if req.context.tainted else "unknown",
    }
    consequence = consequence_of(req)
    if consequence is not None:
        payload["consequence"] = consequence
    sensitivity = sensitivity_of(req, detection)
    if sensitivity is not None:
        payload["data_sensitivity"] = sensitivity
    sink = sink_trust_of(req, detection)
    if sink is not None:
        payload["sink_trust"] = sink
    if req.delegation_chain:
        payload["parent_span_id"] = req.delegation_chain[-1].decision_id
    return {"category": "agent", "type": "tool_call", "source": "authz-broker", "timestamp": now_iso(),
            "correlation_id": f"aab:{instance}", "payload": payload}


class HoldAdvisor:
    """Synchronous client for AgentXDR's hold check; one call per decision."""

    def __init__(self, url: str, token: Optional[str] = None, timeout_s: float = 2.0,
                 client: Optional[httpx.Client] = None):
        self.url = url.rstrip("/") + "/v1/check"
        self._headers = {"Authorization": f"Bearer {token}"} if token else {}
        self._client = client or httpx.Client(timeout=timeout_s)
        self.counters = {"consulted": 0, "held": 0, "unavailable": 0}

    def consult(self, req: DecideRequest, decision_id: str, detection: Optional[DetectionSettings] = None) -> HoldVerdict:
        self.counters["consulted"] += 1
        sent = {"sink_trust": sink_trust_of(req, detection), "data_sensitivity": sensitivity_of(req, detection)}
        try:
            r = self._client.post(self.url, json=hold_event(req, decision_id, detection), headers=self._headers)
            r.raise_for_status()
            disposition = r.json().get("disposition")
            if not isinstance(disposition, dict) or disposition.get("action") not in ("hold", "allow"):
                raise ValueError("no disposition in AgentXDR answer")
        except (httpx.HTTPError, ValueError, AttributeError) as exc:
            # ValueError covers a non-JSON body; AttributeError a JSON body that is not an object.
            self.counters["unavailable"] += 1
            fail_open = consequence_of(req) in FAIL_OPEN and not exfiltration_shaped(req, detection)
            logger.warning("AgentXDR hold check unavailable (%s): %s", "fail-open" if fail_open else "fail-closed",
                           type(exc).__name__)
            if not fail_open:
                self.counters["held"] += 1
            return HoldVerdict(not fail_open, [UNAVAILABLE], type(exc).__name__, **sent)
        reasons = [str(x)[:64] for x in disposition.get("reasons") or [] if isinstance(x, str)][:8]
        if disposition["action"] == "hold":
            self.counters["held"] += 1
            return HoldVerdict(True, reasons, **sent)
        return HoldVerdict(False, reasons, **sent)


def advisor_from_env() -> Optional[HoldAdvisor]:
    url = os.environ.get("AAB_AGENTXDR_URL")
    if not url:
        return None
    return HoldAdvisor(url, os.environ.get("AAB_AGENTXDR_TOKEN") or None,
                       float(os.environ.get("AAB_AGENTXDR_TIMEOUT_S", "2.0")))
