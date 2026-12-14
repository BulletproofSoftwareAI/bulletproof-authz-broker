"""Wire models for the decision contract (PRD App. A.1).

Unknown fields are refused everywhere (``extra="forbid"``): a field the PDP
does not understand is never silently ignored, because a caller that thinks it
set a constraint the PDP dropped is worse than a 422.

Contract extensions beyond A.1, all optional and backwards compatible:

* ``principal.identity.card`` — the signed agent card for ``agent-card``;
* ``delegation_chain[].node_id`` / ``.decision`` — a link to a decision made by
  another federated node (Phase 3), carried as that node's signed decision;
* ``context.currency`` — required whenever ``context.amount`` is set;
* ``context.approval_id`` — redeems a human approval of an earlier escalation;
* ``context.derived_from`` / ``context.tainted`` — provenance of an action the
  agent derived from untrusted content (web pages, mail) — Phases 1–2;
* ``context.consequence`` — the action's consequence class, for the AgentXDR
  hold check (:mod:`aab.detection`). Unset means unlabeled, never read-only.
"""

from __future__ import annotations

from datetime import datetime
from decimal import Decimal
from typing import Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

SURFACES = ("a2a", "web", "email", "federation")


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=False)


class Identity(_Strict):
    scheme: Literal["spiffe", "did", "agent-card"]
    subject: str = Field(..., min_length=1, max_length=512)
    proof: str = Field(..., min_length=1, max_length=32_000)
    card: Optional[dict] = None


class Principal(_Strict):
    agent_class: str = Field(..., min_length=1, max_length=128, pattern=r"^[A-Za-z0-9][A-Za-z0-9_.:/-]*$")
    agent_version: str = Field(..., pattern=r"^sha256:[0-9a-f]{64}$")
    agent_instance: str = Field(..., min_length=1, max_length=200, pattern=r"^[A-Za-z0-9][A-Za-z0-9_.:-]*$")
    identity: Identity

    @field_validator("agent_class", "agent_instance")
    @classmethod
    def _not_a_view_label(cls, v: str) -> str:
        # Views file claims that did not hold under "unverified:<name>"; a real
        # agent named that way would mix into another agent's filing.
        if v.startswith("unverified:"):
            raise ValueError("must not start with 'unverified:'")
        return v


class DelegationLink(_Strict):
    decision_id: str = Field(..., min_length=1, max_length=100)
    agent_instance: Optional[str] = Field(None, max_length=200)
    node_id: Optional[str] = Field(None, max_length=200)
    decision: Optional[dict] = None  # a remote node's signed decision (Phase 3)


class Action(_Strict):
    capability: str = Field(..., min_length=1, max_length=200)
    verb: str = Field(..., min_length=1, max_length=64, pattern=r"^[a-z0-9_][a-z0-9_-]*$")


class Resource(_Strict):
    id: str = Field(..., min_length=1, max_length=2048)
    classification: str = Field(..., min_length=1, max_length=64)


class Context(_Strict):
    reach: Optional[str] = Field(None, max_length=300)
    requested_at: Optional[datetime] = None
    amount: Optional[Decimal] = None
    currency: Optional[str] = Field(None, pattern=r"^[A-Z]{3}$")
    approval_id: Optional[str] = Field(None, max_length=100)
    derived_from: list[str] = Field(default_factory=list, max_length=64)
    tainted: bool = False
    consequence: Optional[Literal["read_only", "reversible", "irreversible", "financial"]] = None

    @field_validator("amount")
    @classmethod
    def _finite_non_negative(cls, v: Optional[Decimal]) -> Optional[Decimal]:
        if v is not None and (not v.is_finite() or v < 0):
            raise ValueError("amount must be a finite, non-negative decimal")
        return v

    @field_validator("derived_from")
    @classmethod
    def _short_ids(cls, v: list[str]) -> list[str]:
        if any(not isinstance(x, str) or not 0 < len(x) <= 200 for x in v):
            raise ValueError("derived_from entries must be 1-200 character ids")
        return v

    @model_validator(mode="after")
    def _currency_with_amount(self) -> "Context":
        if self.amount is not None and self.currency is None:
            raise ValueError("context.currency is required when context.amount is set")
        return self


class DecideRequest(_Strict):
    principal: Principal
    delegation_chain: list[DelegationLink] = Field(default_factory=list, max_length=64)
    action: Action
    resource: Resource
    context: Context = Field(default_factory=Context)
    surface: Literal["a2a", "web", "email", "federation"]
    # Advisory and one-directional: a PEP may ask for "enforce" on an agent
    # policy has in observe, never the reverse. Omitted means "as policy says".
    mode: Optional[Literal["enforce", "observe"]] = None


class Obligation(_Strict):
    type: Literal["inject_credential"]
    ref: str
    ttl_s: int
    credential_id: str
    inject: str = "authorization_bearer"


def request_fingerprint(req: DecideRequest) -> dict:
    """What a human approval is bound to: who, on whose behalf, what, where, how much.

    Excludes the identity proof (it rotates per call) and the approval id
    itself, so the same action re-submitted with the approval matches.
    """
    ctx = req.context
    return {
        "agent_class": req.principal.agent_class,
        "agent_version": req.principal.agent_version,
        "agent_instance": req.principal.agent_instance,
        "chain": [link.decision_id for link in req.delegation_chain],
        "capability": req.action.capability,
        "verb": req.action.verb,
        "resource": req.resource.id,
        "classification": req.resource.classification,
        "reach": ctx.reach,
        "amount": str(ctx.amount) if ctx.amount is not None else None,
        "currency": ctx.currency,
        "surface": req.surface,
        # Only when set, so approvals of requests that never carried it keep their digest.
        **({"consequence": ctx.consequence} if ctx.consequence is not None else {}),
    }


def request_digest_body(req: DecideRequest) -> dict:
    """The whole request as canonical-encodable JSON (decimals as strings).

    An unset ``context.consequence`` is left out, so a request that does not use
    it has the same digest (and request-bound proofs) as before the field existed.
    """
    body = req.model_dump(mode="json")
    if body["context"].get("consequence") is None:
        body["context"].pop("consequence", None)
    return body
