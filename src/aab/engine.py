"""The decision core (PDP): one lifecycle for every surface (PRD §4.2).

    1. Authenticate the agent (and, through the delegation chain, whom it acts for).
    2. Authorize on capability, classification ceiling, reach, time (+ spend),
       for the agent's own grant AND every ancestor's: delegation intersection.
    3. Broker the credential on allow (an obligation; never the secret).
    4. Decide allow / deny / escalate. With the AgentXDR hold check configured
       (:mod:`aab.detection`), a call AgentXDR holds escalates for a verdict.
    5. Record a signed, hash-chained ledger record, and sign the response.

Hard vs soft outcomes
---------------------
Authorization outcomes are *soft*: in observe mode they become ``would_be``
and the response is ``allow`` (PRD A.1). Four outcomes are *hard* and deny in
every mode, because observe mode records an agent's real behaviour; it is not
a way around who the agent is:

* the identity did not verify ("identity is the gate", principle 1);
* the verified identity is not bound to the claimed agent class or version;
* the principal or an ancestor is frozen (the kill switch must always work);
* the delegation chain is forged or inconsistent (not merely too narrow).

Mode
----
Effective mode is ``enforce`` if policy says so for the agent class OR the
request asks for it. A request can never downgrade enforce to observe.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from pathlib import Path
from typing import Any, Callable, Optional

from .attribution import (
    BINDING_REASON,
    CARD_CLASS_DETAIL,
    INSTANCE_OWNED_DETAIL,
    NOT_BOUND_DETAIL,
    NOT_ENROLLED_DETAIL,
    attributed_principal,
)
from .broker import CredentialBroker
from .canonical import digest, without
from .crypto import SigningKey
from .detection import HoldAdvisor, HoldVerdict
from .grant import (
    Grant,
    caps_allow,
    capability_matches,
    normalize_reach,
    period_key,
    reach_matches,
    validate_capability,
)
from .identity import CLOCK_SKEW_S, IdentityError, IdentityVerifier, VerifiedIdentity
from .ids import decision_id as new_decision_id
from .ids import new_id
from .ledger import Ledger, now_iso
from .logsafe import get_logger, lg
from .mail import JTI_RE, IntentError
from .models import DecideRequest, request_digest_body, request_fingerprint
from .peers import Peer, PortableDecisionError, parse_peers, verify_portable_decision
from .policy import Policy, load_policy

logger = get_logger(__name__)

REASONS = {
    "allow": "within grant",
    "capability": "capability not granted",
    "classification": "classification exceeds ceiling",
    "time": "out of time window",
    "reach": "reach denied",
    "delegation": "delegation intersection denied",
    "spend": "budget exceeded",
    "escalate": "escalated for human approval",
    "frozen": "frozen",
    "identity": "identity not verified",
    "binding": "identity not bound to agent class",
    "chain": "delegation chain invalid",
    "approved": "approved by human",
    "approval": "approval not valid for this request",
    "reputation": "reputation below threshold",
    "intent": "request does not match the signed intent",
    "replay": "message replayed",
    "hold": "held for a verdict",
}

AXES = ("capability", "classification", "reach", "time", "spend")


@dataclass
class PepCaller:
    """The authenticated PEP (or operator) making the call."""

    name: str
    roles: frozenset[str]
    #: The stored hash of the token that authenticated this call (for a step-up check); never recorded.
    token_sha256: Optional[bytes] = field(default=None, repr=False, compare=False)


@dataclass
class Outcome:
    decision: str  # allow | deny | escalate
    reason: str
    failed_axis: Optional[str] = None
    failed_link: Optional[int] = None
    hard: bool = False
    detail: Optional[str] = None


@dataclass
class _ChainEntry:
    label: str  # agent class (or peer:alias for a peer ceiling)
    grant: Grant


#: The responder role (auth.ROLES): freeze, and lift only its own freezes.
RESPONDER_ROLE = "responder"
#: Control record capability: an operator frees an instance name for a new first use.
INSTANCE_RELEASE_CAP = "aab.instance.release"
# Console activity records (who signed in or out, who exported the ledger); never enforced from.
CONSOLE_SIGNIN_CAP = "aab.console.signin"
CONSOLE_SIGNOUT_CAP = "aab.console.signout"
LEDGER_EXPORT_CAP = "aab.ledger.export"
CONSOLE_CAPS = frozenset({CONSOLE_SIGNIN_CAP, CONSOLE_SIGNOUT_CAP, LEDGER_EXPORT_CAP})
#: Control record capabilities for API tokens. A revocation is enforced from the ledger: it is
#: replayed at start, so it survives a restart without the host's tokens file being writable.
TOKEN_REVOKE_CAP = "aab.token.revoke"
TOKENS_RELOAD_CAP = "aab.tokens.reload"
#: Scheme recorded for an owner an operator assigned on release.
ASSIGNED_SCHEME = "assigned"


def instance_owner(subject: str) -> str:
    """The owner an instance name is bound to: the verified identity's subject.

    The subject alone, not the scheme: a key presented as a ``did`` and inside
    an agent card is the same key, so it keeps its own names under either.
    """
    return subject


def _apply_freeze(st: "EngineState", bucket: set, key: str, marker: tuple[str, str], *, unfreeze: bool, responder: bool) -> None:
    """One freeze or unfreeze, live or replayed from the ledger (same rule both ways).

    A responder's freeze marks the target as a responder's only when the target
    was not already frozen by someone else: re-freezing an operator's freeze
    must not hand it to the responder to lift. An operator's freeze or any
    unfreeze clears the mark.
    """
    if unfreeze:
        bucket.discard(key)
        st.responder_frozen.discard(marker)
        return
    if responder:
        if key not in bucket:
            st.responder_frozen.add(marker)
    else:
        st.responder_frozen.discard(marker)
    bucket.add(key)


@dataclass
class EngineState:
    frozen_instances: set[str] = field(default_factory=set)
    frozen_classes: set[str] = field(default_factory=set)
    # Freezes a responder-only token placed on a target nobody else had frozen,
    # ("agent_class" | "agent_instance", name). Only these may a responder lift.
    responder_frozen: set[tuple[str, str]] = field(default_factory=set)
    spend: dict[tuple[str, str, str], Decimal] = field(default_factory=dict)
    # Revoked API tokens by fingerprint (aab.auth.token_fingerprint): {"name", "at", "by"}.
    revoked_tokens: dict[str, dict] = field(default_factory=dict)


class ControlPlane:
    """The PDP. Thread-safe; one instance per node."""

    def __init__(
        self,
        policy_path: str | Path,
        ledger: Ledger,
        key: SigningKey,
        broker: Optional[CredentialBroker] = None,
        clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
        hold_advisor: Optional[HoldAdvisor] = None,
    ):
        self.policy_path = Path(policy_path)
        self.ledger = ledger
        self.key = key
        self.node_id = key.did
        self.broker = broker or CredentialBroker()
        self.clock = clock
        self.hold_advisor = hold_advisor
        self._lock = threading.RLock()
        self.state = EngineState()
        self.reputation: Any = None  # set by the federation layer (Phase 3)
        self.policy: Policy
        self.verifier: IdentityVerifier
        self.peers: dict[str, Peer] = {}
        self._activate(load_policy(self.policy_path), actor="startup")
        self._rebuild_state()

    # --- policy -------------------------------------------------------------

    def _activate(self, policy: Policy, actor: str, *, reason: str = "", step_up: bool = False) -> None:
        peers = parse_peers(policy.federation, policy.levels)
        verifier = IdentityVerifier(policy.identity, tuple(peers), base_dir=self.policy_path.parent)
        for a in policy.agents.values():
            for m in a.credentials.values():
                if m.ref.startswith("dev://") and not self.broker.allow_dev:
                    raise ValueError(
                        f"agents.{a.agent_class}.credentials uses {m.ref} but dev credentials are disabled"
                        " (AAB_ALLOW_DEV_CREDENTIALS=1 for development only)"
                    )
        body: dict[str, Any] = {
            "action": {"capability": "aab.policy.activate", "verb": "activate"},
            "policy_version": policy.version,
            "detail": {"policy_digest": policy.digest, "agents": sorted(policy.agents)},
            "human_actor": actor,
        }
        if reason:
            body["reason"] = reason[:500]
        if step_up:
            body["step_up"] = True
        with self._lock:
            # Record first, then swap: if the ledger write fails, the previous
            # policy stays active and no policy is ever active without its record.
            self.ledger.append("control", body)
            self.policy, self.verifier, self.peers = policy, verifier, peers
        logger.info("policy %s activated (%s)", lg(policy.version), policy.digest)

    def reload_policy(self, actor: str, *, reason: str = "", step_up: bool = False) -> Policy:
        """Load and validate the policy file; on any error keep the current one.

        ``reason`` (a person's typed reason) and ``step_up`` (they re-entered their
        token for this change) go into the activation record when given.
        """
        policy = load_policy(self.policy_path)
        self._activate(policy, actor, reason=reason, step_up=step_up)
        return policy

    def _rebuild_state(self) -> None:
        """Freeze state and spend totals come from the ledger, so they survive restarts."""
        st = EngineState()
        for rec in self.ledger.iter_kind("control"):
            cap = (rec.get("action") or {}).get("capability")
            target = rec.get("target") or {}
            if cap in ("aab.freeze", "aab.unfreeze"):
                inst, cls = target.get("agent_instance"), target.get("agent_class")
                bucket, key = (st.frozen_instances, inst) if inst else (st.frozen_classes, cls)
                if key:
                    marker = ("agent_instance", inst) if inst else ("agent_class", cls)
                    _apply_freeze(st, bucket, key, marker, unfreeze=cap != "aab.freeze", responder=rec.get("role") == RESPONDER_ROLE)
            elif cap == TOKEN_REVOKE_CAP and target.get("fingerprint"):
                st.revoked_tokens[target["fingerprint"]] = {"name": target.get("token"), "at": rec.get("ts"), "by": rec.get("human_actor")}
        for subject, currency, day, month, amount in self.ledger.spend_rows():
            a = Decimal(amount)
            for pk in (f"day:{day}", f"month:{month}", "total"):
                k = (subject, currency, pk)
                st.spend[k] = st.spend.get(k, Decimal(0)) + a
        with self._lock:
            self.state = st
        self._backfill_instance_owners()

    def _backfill_instance_owners(self) -> None:
        """Once per ledger: seed instance owners from decisions made before they existed.

        A decision whose identity verified and whose binding held claimed its
        instance name; the earliest such decision per name wins, as first use
        would have, unless its key is no longer bound in the current policy
        (rotated out), when a later key takes it, as it would live. Releases are
        replayed in order. Runs at most once (a meta flag), before the node
        serves; ``claimed_at`` is the claiming record's time.
        """
        if self.ledger.instance_owners_backfilled():
            return
        stale = self._stale_owner(self.policy)
        for rec in self.ledger.iter_all():
            if rec.get("kind") == "control":
                if (rec.get("action") or {}).get("capability") == INSTANCE_RELEASE_CAP:
                    target = rec.get("target") or {}
                    inst = target.get("agent_instance")
                    if inst:
                        self.ledger.release_instance(inst)
                        if target.get("owner"):
                            self.ledger.claim_instance(inst, target["owner"], ASSIGNED_SCHEME, "", at=rec.get("ts"))
                continue
            if rec.get("kind") != "decision":
                continue
            p = rec.get("principal") or {}
            ident = p.get("identity") or {}
            if ident.get("verified") is not True or rec.get("reason") == BINDING_REASON:
                continue
            inst, cls, subject, scheme = p.get("agent_instance"), p.get("agent_class"), ident.get("subject"), ident.get("scheme")
            if inst and cls and subject and scheme:
                self.ledger.claim_instance(inst, instance_owner(subject), scheme, cls, stale=stale, at=rec.get("ts"))
        self.ledger.mark_instance_owners_backfilled()

    # --- control actions ----------------------------------------------------

    def freeze(
        self,
        *,
        actor: str,
        agent_instance: Optional[str] = None,
        agent_class: Optional[str] = None,
        reason: str = "",
        unfreeze: bool = False,
        responder: bool = False,
        step_up: bool = False,
    ) -> dict:
        """Freeze (or lift a freeze on) one instance or one class.

        ``responder`` marks a caller holding the responder role and not the
        operator role (an automated responder such as AgentXDR). It may freeze
        anything, but may lift only a freeze it placed on a target that was not
        already frozen: an operator's freeze stands until an operator lifts it.
        Its records carry ``"role": "responder"``; others keep their shape.
        """
        if bool(agent_instance) == bool(agent_class):
            raise ValueError("freeze exactly one of agent_instance or agent_class")
        cap = "aab.unfreeze" if unfreeze else "aab.freeze"
        marker = ("agent_instance", agent_instance) if agent_instance else ("agent_class", agent_class)
        with self._lock:
            if unfreeze and responder and marker not in self.state.responder_frozen:
                raise PermissionError("a responder may lift only a freeze a responder made")
            body: dict[str, Any] = {
                "action": {"capability": cap, "verb": "unfreeze" if unfreeze else "freeze"},
                "principal": {"agent_class": agent_class, "agent_instance": agent_instance} if agent_class or agent_instance else None,
                "target": {"agent_instance": agent_instance} if agent_instance else {"agent_class": agent_class},
                "human_actor": actor,
                "reason": reason[:500],
                "policy_version": self.policy.version,
            }
            if responder:
                body["role"] = RESPONDER_ROLE
            if step_up:
                body["step_up"] = True
            rec = self.ledger.append("control", body)
            bucket = self.state.frozen_instances if agent_instance else self.state.frozen_classes
            _apply_freeze(self.state, bucket, agent_instance or agent_class, marker, unfreeze=unfreeze, responder=responder)
        return rec

    def release_instance(self, *, actor: str, agent_instance: str, reason: str = "", owner: Optional[str] = None, step_up: bool = False) -> dict:
        """Free an instance name taken by the wrong agent (operator only).

        With ``owner`` (an identity subject) the name goes straight to that
        identity, so the squatter cannot win it back; without, its next
        verified, bound use owns it. The release is a signed control record, so
        a rebuilt owner table honours it too.
        """
        target: dict[str, Any] = {"agent_instance": agent_instance}
        if owner:
            # Only an identity the current policy binds: a typo or an unbound
            # subject would hand the name straight back to the squatter.
            if owner.startswith("unverified:") or self._stale_now(ASSIGNED_SCHEME, owner):
                raise ValueError("owner must be an identity subject the current policy binds")
            target["owner"] = owner
        body: dict[str, Any] = {
            "action": {"capability": INSTANCE_RELEASE_CAP, "verb": "release"},
            "principal": {"agent_class": None, "agent_instance": agent_instance},
            "target": target,
            "human_actor": actor,
            "reason": reason[:500],
            "policy_version": self.policy.version,
        }
        if step_up:
            body["step_up"] = True
        with self._lock:
            rec = self.ledger.append("control", body)
            self.ledger.release_instance(agent_instance)
            if owner:
                self.ledger.claim_instance(agent_instance, owner, ASSIGNED_SCHEME, "")
        return rec

    @staticmethod
    def _stale_owner(policy: Policy) -> Callable[[str, str], bool]:
        """Is an instance owner no longer bound in ``policy`` (its key rotated out)?

        Judged by the subject alone, whatever scheme first claimed the name: a
        subject bound by name is current while some class lists it; a did:key
        subject is also current while the policy trusts any card issuer, since
        it may be bound through a card (the broker cannot tell from policy which
        keys an issuer vouches for). Conservative: a rotated card key keeps its
        names until an operator releases them.
        """
        has_issuers = any(b.startswith("card-issuer:") for a in policy.agents.values() for b in a.identities)

        def stale(_scheme: str, subject: str) -> bool:
            if subject in policy.direct_bindings:
                return False
            return not (has_issuers and subject.startswith("did:key:"))

        return stale

    def _stale_now(self, scheme: str, subject: str) -> bool:
        """``_stale_owner`` against the policy active at this instant (read under
        the ledger lock), so a claim racing a reload uses the newest policy."""
        return self._stale_owner(self.policy)(scheme, subject)

    # --- API tokens -------------------------------------------------------------

    def is_token_revoked(self, fingerprint: str) -> bool:
        return fingerprint in self.state.revoked_tokens

    def revoke_token(self, *, actor: str, name: str, fingerprint: str, roles: frozenset[str] | set[str], reason: str, step_up: bool = False) -> dict:
        """Revoke one API token (by the fingerprint of its stored hash), as a signed control record.

        Recorded first, then enforced; replayed from the ledger at start. Raises
        ValueError if that token is already revoked.
        """
        with self._lock:
            if fingerprint in self.state.revoked_tokens:
                raise ValueError("this token is already revoked")
            body: dict[str, Any] = {
                "action": {"capability": TOKEN_REVOKE_CAP, "verb": "revoke"},
                "target": {"token": name, "fingerprint": fingerprint, "roles": sorted(roles)},
                "human_actor": actor,
                "reason": reason[:500],
                "policy_version": self.policy.version,
            }
            if step_up:
                body["step_up"] = True
            rec = self.ledger.append("control", body)
            self.state.revoked_tokens[fingerprint] = {"name": name, "at": rec.get("ts"), "by": actor}
        return rec

    def record_tokens_reload(self, *, actor: str, reason: str, detail: dict) -> dict:
        """A re-read of the tokens file, as a signed control record (names only, never hashes)."""
        body: dict[str, Any] = {
            "action": {"capability": TOKENS_RELOAD_CAP, "verb": "reload"},
            "human_actor": actor,
            "detail": detail,
            "policy_version": self.policy.version,
        }
        if reason:
            body["reason"] = reason[:500]
        return self.ledger.append("control", body)

    def is_frozen(self, agent_class: str, agent_instance: str) -> bool:
        return agent_instance in self.state.frozen_instances or agent_class in self.state.frozen_classes

    def decide_escalation(self, escalation_id: str, *, approve: bool, actor: str, note: str = "") -> dict:
        esc = self.ledger.get_escalation(escalation_id)
        if esc is None:
            raise KeyError("no such escalation")
        to = "approved" if approve else "rejected"
        if not self.ledger.transition_escalation(escalation_id, "pending", to, actor=actor):
            raise ValueError(f"escalation is {esc['status']}, not pending")
        return self.ledger.append(
            "control",
            {
                "action": {"capability": "aab.escalation." + ("approve" if approve else "reject"), "verb": to},
                "principal": {k: esc["summary"]["principal"].get(k) for k in ("agent_class", "agent_instance")},
                "target": {"escalation_id": escalation_id, "decision_id": esc["record_id"]},
                "human_actor": actor,
                "reason": note[:500],
                "policy_version": self.policy.version,
            },
        )

    def record_observation(self, caller: PepCaller, decision_id: Optional[str], obs_type: str, detail: dict) -> dict:
        body: dict[str, Any] = {
            "action": {"capability": "aab.observation", "verb": obs_type[:64]},
            "target": {"decision_id": decision_id},
            "detail": detail,
            "pep": caller.name,
        }
        if decision_id:
            ref = self.ledger.get(decision_id)
            if ref and ref.get("principal"):
                # Filed under the same name the referenced decision is (aab.attribution).
                p = attributed_principal(ref)
                body["principal"] = {k: p.get(k) for k in ("agent_class", "agent_instance", "agent_version")}
        return self.ledger.append("observation", body)

    def record_console_event(self, *, actor: str, roles: frozenset[str] | set[str], capability: str, verb: str, detail: Optional[dict] = None) -> dict:
        """A person's console sign-in, sign-out or ledger export, as a signed control record.

        Nothing is enforced from these records: they exist so an auditor can see who used the
        console and who took a copy of the ledger. ``capability`` is one of CONSOLE_CAPS.
        """
        if capability not in CONSOLE_CAPS:
            raise ValueError(f"not a console capability: {capability}")
        body: dict[str, Any] = {
            "action": {"capability": capability, "verb": verb[:32]},
            "human_actor": actor,
            "roles": sorted(roles),
            "policy_version": self.policy.version,
        }
        if detail:
            body["detail"] = detail
        return self.ledger.append("control", body)

    def record_outage(self, caller: PepCaller, detail: dict) -> dict:
        return self.ledger.append(
            "control",
            {
                "action": {"capability": "aab.outage", "verb": "report"},
                "detail": detail,
                "pep": caller.name,
                "policy_version": self.policy.version,
            },
        )

    # --- the decision ---------------------------------------------------------

    def decide(self, req: DecideRequest, caller: PepCaller) -> dict:
        now = self.clock()
        policy, verifier, peers = self.policy, self.verifier, self.peers
        body = request_digest_body(req)
        rdigest = digest(body)
        # The proof may bind to the request; that digest excludes the proof itself.
        proofless = dict(body)
        proofless["principal"] = dict(body["principal"])
        proofless["principal"]["identity"] = without(body["principal"]["identity"], "proof")
        bind_digest = digest(proofless)
        agent = policy.agent(req.principal.agent_class)
        mode = "enforce" if (req.mode == "enforce" or (agent is not None and agent.mode == "enforce")) else "observe"

        verified: Optional[VerifiedIdentity] = None
        outcome: Optional[Outcome] = None
        chain: list[_ChainEntry] = []
        try:
            verified = verifier.verify(
                req.principal,
                request_digest=bind_digest,
                pep_can_attest_x509="attest_x509" in caller.roles,
                now=now,
                async_max_age_s=policy.email.replay_window_s if req.surface == "email" else None,
            )
        except IdentityError as exc:
            outcome = Outcome("deny", REASONS["identity"], hard=True, detail=str(exc))

        if outcome is None:
            outcome = self._check_binding(req, verified, agent, policy)
        intent_info = None
        if outcome is None and req.surface == "email" and verified is not None and isinstance(verified.claims.get("intent"), dict):
            outcome, intent_info = self._check_intent(req, policy, verified, now)
        human_actor = None
        escalation_id = None
        spend_rows: list[tuple[str, str, str, str, Decimal]] = []
        did = new_decision_id()

        # AgentXDR hold check (DEC-07): a network call, so made before the lock,
        # and only for a caller who passed the identity gates (hard denials stand
        # without it). Fails closed inside the advisor.
        hold: Optional[HoldVerdict] = None
        if outcome is None and self.hold_advisor is not None:
            hold = self.hold_advisor.consult(req, did, policy.detection)

        with self._lock:
            if outcome is None:
                outcome, chain = self._check_chain(req, policy, peers, verified, now)
            if outcome is None:
                outcome = self._authorize(req, policy, chain, verified, now)
                # A held call policy would allow waits for a human verdict. A deny
                # stays a deny; a policy escalation already waits for one.
                if hold is not None and hold.hold and outcome.decision == "allow":
                    outcome = Outcome("escalate", REASONS["hold"], "detection", detail=hold.detail)

            would_be = None
            final = outcome
            if not outcome.hard:
                if outcome.decision == "escalate" and req.context.approval_id:
                    final, human_actor = self._redeem_approval(req, outcome, now)
                if mode == "observe":
                    would_be = final.decision
                    final = Outcome("allow", "observe mode", final.failed_axis, final.failed_link, detail=final.detail)

            if final.decision == "escalate":
                escalation_id = new_id("esc")

            if final.decision == "allow" and req.context.amount is not None and req.context.amount > 0:
                day, month = period_key("day", now), period_key("month", now)
                for entry in chain:
                    spend_rows.append((entry.label, req.context.currency, day, month, req.context.amount))

            obligations = []
            if final.decision == "allow" and agent is not None:
                for pattern, m in sorted(agent.credentials.items()):
                    if capability_matches(pattern, req.action.capability):
                        cid = self.broker.register(did, m.ref, m.ttl_s, m.inject, caller.name, policy.decision_ttl_s)
                        obligations.append({"type": "inject_credential", "ref": m.ref, "ttl_s": m.ttl_s, "credential_id": cid, "inject": m.inject})
                        break

            issued = now.astimezone(timezone.utc)
            record_body: dict[str, Any] = {
                "decision_id": did,
                "ts": now_iso(),
                "principal": {
                    "agent_class": req.principal.agent_class,
                    "agent_version": req.principal.agent_version,
                    "agent_instance": req.principal.agent_instance,
                    "identity": {"scheme": req.principal.identity.scheme, "subject": req.principal.identity.subject, "verified": verified is not None},
                },
                "delegation_chain": [link.decision_id for link in req.delegation_chain],
                "delegation_nodes": [link.node_id for link in req.delegation_chain] if any(l.node_id for l in req.delegation_chain) else None,
                "surface": req.surface,
                "action": req.action.model_dump(),
                "resource": req.resource.model_dump(),
                "context": {
                    "reach": req.context.reach,
                    "amount": str(req.context.amount) if req.context.amount is not None else None,
                    "currency": req.context.currency,
                    "requested_at": req.context.requested_at.isoformat() if req.context.requested_at else None,
                    "approval_id": req.context.approval_id,
                    "derived_from": req.context.derived_from or None,
                    "tainted": req.context.tainted or None,
                    # Only when set: records of requests without it keep their shape.
                    **({"consequence": req.context.consequence} if req.context.consequence is not None else {}),
                },
                "intent": intent_info,
                "decision": final.decision,
                "reason": final.reason,
                "failed_axis": final.failed_axis,
                "failed_link": final.failed_link,
                "detail": final.detail,
                "would_be": would_be,
                "obligations": [without(o, "credential_id") for o in obligations],
                "policy_version": policy.version,
                "mode": mode,
                "human_actor": human_actor,
                "escalation_id": escalation_id,
                "request_digest": rdigest,
                "pep": caller.name,
            }
            if hold is not None:  # only with the AgentXDR hold check configured
                record_body["hold"] = hold.record()
            self.ledger.append("decision", record_body, spend=spend_rows)
            for subject, currency, day, month, amount in spend_rows:
                for pk in (f"day:{day}", f"month:{month}", "total"):
                    k = (subject, currency, pk)
                    self.state.spend[k] = self.state.spend.get(k, Decimal(0)) + amount

            if escalation_id:
                self.ledger.put_escalation(
                    {
                        "escalation_id": escalation_id,
                        "created_at": now_iso(),
                        "expires_at": (issued + timedelta(seconds=policy.approval_ttl_s)).isoformat(),
                        "record_id": did,
                        "fingerprint": digest(request_fingerprint(req)),
                        "summary": {
                            "principal": record_body["principal"],
                            "on_behalf_of": record_body["delegation_chain"],
                            "surface": req.surface,
                            "action": record_body["action"],
                            "resource": record_body["resource"],
                            "context": record_body["context"],
                            "why": final.detail or final.reason,
                            "failed_axis": final.failed_axis,
                        },
                    }
                )

        response: dict[str, Any] = {
            "decision": final.decision,
            "decision_id": did,
            "obligations": obligations,
            "reason": final.reason,
            "policy_version": policy.version,
            "mode": mode,
            "would_be": would_be,
            "failed_axis": final.failed_axis,
            "escalation_id": escalation_id,
            # Echo of what was decided, so any PEP (in any language) can check
            # the signed decision is for the call it is about to make, and so a
            # decision is portable: self-describing wherever it is verified.
            "principal": {"agent_class": req.principal.agent_class, "agent_instance": req.principal.agent_instance},
            # The identity the decision was about (a public key or SPIFFE ID),
            # so reputation reports can name who a decision concerned.
            "subject": req.principal.identity.subject,
            "delegation_chain": [link.decision_id for link in req.delegation_chain],
            "action": req.action.model_dump(),
            "resource": req.resource.model_dump(),
            "surface": req.surface,
            "request_digest": rdigest,
            "issued_at": issued.isoformat(),
            "expires_at": (issued + timedelta(seconds=policy.decision_ttl_s)).isoformat(),
            "node_id": self.node_id,
        }
        response["signature"] = self.key.sign(response)
        return response

    # --- steps ---------------------------------------------------------------

    def _check_intent(self, req: DecideRequest, policy: Policy, v: VerifiedIdentity, now: datetime) -> tuple[Optional[Outcome], Optional[dict]]:
        """Email (Phase 2): the request must be exactly what the sender signed, once.

        The proof is the sender agent's signed intent (see :mod:`aab.mail`).
        Its action, resource and amount are re-derived here from the signed
        claims and the policy's intent schema, so a PEP cannot substitute a
        different action; its ``jti`` is claimed once until ``exp`` (F2.5).
        """
        claims = v.claims
        intent, msg, jti = claims.get("intent"), claims.get("msg"), claims.get("jti")

        def bad(detail: str, reason: str = "intent") -> tuple[Outcome, None]:
            return Outcome("deny", REASONS[reason], hard=True, detail=detail), None

        if not isinstance(jti, str) or not JTI_RE.match(jti):
            return bad("signed intent needs a jti")
        if not isinstance(msg, dict) or not isinstance(msg.get("from"), str):
            return bad("signed intent needs msg.from")
        spec = policy.email.intents.get(intent.get("type")) if isinstance(intent.get("type"), str) else None
        if spec is None:
            return bad("intent type is not declared in policy")
        try:
            want = spec.to_action(intent.get("params", {}), msg["from"])
        except IntentError as exc:
            return bad(f"intent: {exc}")
        got = {
            "capability": req.action.capability,
            "verb": req.action.verb,
            "resource": req.resource.id,
            "classification": req.resource.classification,
            "reach": req.context.reach,
            "amount": req.context.amount,
            "currency": req.context.currency,
        }
        if got != want:
            diff = sorted(k for k in want if want[k] != got[k])
            return bad(f"request differs from signed intent in {diff}")
        if req.delegation_chain:
            return bad("a signed intent is the sender's own request; it carries no delegation chain")
        if not self.ledger.claim_nonce(f"email:{v.subject}", jti, float(claims["exp"]) + CLOCK_SKEW_S, now.timestamp()):
            return bad("intent jti already used", "replay")
        return None, {"type": spec.type, "jti": jti, "from": msg["from"][:254], "message_id": str(msg.get("message_id", ""))[:300] or None}

    def _check_binding(self, req: DecideRequest, v: Optional[VerifiedIdentity], agent, policy: Policy) -> Optional[Outcome]:
        if v is None:
            return None
        if agent is None:
            return Outcome("deny", REASONS["binding"], hard=True, detail=NOT_ENROLLED_DETAIL)
        if not (v.bindings & agent.identities):
            return Outcome("deny", REASONS["binding"], hard=True, detail=NOT_BOUND_DETAIL)
        # A key bound by name to one class acts as that class only, even when it
        # also presents a card an issuer made for another class.
        named = policy.direct_bindings.get(v.subject)
        if named is not None and named != req.principal.agent_class:
            return Outcome("deny", REASONS["binding"], hard=True, detail=NOT_BOUND_DETAIL)
        if v.attested_class is not None and v.attested_class != req.principal.agent_class:
            return Outcome("deny", REASONS["binding"], hard=True, detail=CARD_CLASS_DETAIL)
        if v.attested_version is not None and v.attested_version != req.principal.agent_version:
            return Outcome("deny", REASONS["binding"], hard=True, detail="agent card attests a different agent version")
        if agent.versions and req.principal.agent_version not in agent.versions:
            return Outcome("deny", REASONS["binding"], hard=True, detail="agent version is not pinned in policy")
        # agent_instance is the caller's own claim. Its first verified, bound use
        # ties the name to that identity (until an operator releases it), so no
        # other key, in this class or another, can act under it; its denied
        # attempts are filed under unverified:<name>, not charged to the owner.
        # The claim is made here, before the intent, chain and authorize steps,
        # so a call those deny has still claimed its name (backfill agrees).
        owner = instance_owner(v.subject)
        if self.ledger.claim_instance(req.principal.agent_instance, owner, v.scheme, req.principal.agent_class, stale=self._stale_now) != owner:
            return Outcome("deny", REASONS["binding"], hard=True, detail=INSTANCE_OWNED_DETAIL)
        if self.is_frozen(req.principal.agent_class, req.principal.agent_instance):
            return Outcome("deny", REASONS["frozen"], hard=True)
        return None

    def _check_chain(self, req: DecideRequest, policy: Policy, peers: dict[str, Peer], v: VerifiedIdentity, now: datetime) -> tuple[Optional[Outcome], list[_ChainEntry]]:
        links = req.delegation_chain
        entries: list[_ChainEntry] = []

        def bad(why: str, i: Optional[int] = None) -> tuple[Outcome, list]:
            return Outcome("deny", REASONS["chain"], "delegation", i, hard=True, detail=why), []

        if len(links) > policy.delegation_max_depth:
            return bad("delegation chain deeper than delegation.max_depth")
        seen_ids: list[str] = []
        for i, link in enumerate(links):
            target_class = req.principal.agent_class if i + 1 == len(links) else None
            if link.node_id and link.node_id != self.node_id:
                # Remote parent (Phase 3): a peer's signed, portable decision.
                if link.decision is None:
                    return bad("remote link carries no signed decision", i)
                try:
                    d = verify_portable_decision(link.decision, peers, now, max_age_s=policy.delegation_max_age_s)
                except PortableDecisionError as exc:
                    return bad(f"remote decision: {exc}", i)
                if d["node_id"] != link.node_id or d.get("decision_id") != link.decision_id:
                    return bad("remote link does not match its decision", i)
                if d.get("decision") != "allow" or d.get("would_be") not in (None, "allow"):
                    return bad("remote parent decision was not an allow", i)
                cap = (d.get("action") or {}).get("capability", "")
                if not any(capability_matches(p, cap) for p in policy.delegation_capabilities):
                    return bad("remote parent decision is not a delegation", i)
                rec_principal = d.get("principal") or {}
                rec_resource = d.get("resource") or {}
                peer = peers[d["node_id"]]
                entries.append(_ChainEntry(f"peer:{peer.alias}", peer.ceiling))
                low = self._reputation_below(policy, d.get("subject"))
                if low:
                    return Outcome("deny", REASONS["reputation"], "reputation", i, detail=f"remote delegator: {low}"), []
            else:
                rec = self.ledger.get(link.decision_id)
                if rec is None or rec.get("kind") != "decision":
                    return bad("parent decision not found in ledger", i)
                effective = rec.get("would_be") or rec.get("decision")
                if effective != "allow" or rec.get("decision") != "allow":
                    return bad("parent decision was not an allow", i)
                rec_principal = rec.get("principal") or {}
                if link.agent_instance is None or rec_principal.get("agent_instance") != link.agent_instance:
                    return bad("link agent_instance does not match the parent decision", i)
                if rec.get("delegation_chain") != seen_ids:
                    return bad("parent decision was made under a different chain", i)
                cap = (rec.get("action") or {}).get("capability", "")
                if not any(capability_matches(p, cap) for p in policy.delegation_capabilities):
                    return bad("parent decision is not a delegation", i)
                try:
                    ts = datetime.fromisoformat(rec["ts"].replace("Z", "+00:00"))
                except (KeyError, ValueError):
                    return bad("parent decision has no timestamp", i)
                if (now - ts).total_seconds() > policy.delegation_max_age_s:
                    return bad("parent decision older than delegation.max_age_s", i)
                parent_class = rec_principal.get("agent_class")
                parent_policy = policy.agent(parent_class) if parent_class else None
                if parent_policy is None:
                    return bad("parent agent class is no longer in policy", i)
                if self.is_frozen(parent_class, rec_principal.get("agent_instance", "")):
                    return Outcome("deny", REASONS["frozen"], "delegation", i, hard=True, detail="an ancestor is frozen"), []
                rec_resource = rec.get("resource") or {}
                entries.append(_ChainEntry(parent_class, parent_policy.grant))
            # The parent delegated to exactly the next hop.
            if target_class is None:
                nxt = links[i + 1]
                if nxt.node_id and nxt.node_id != self.node_id:
                    nd = nxt.decision or {}
                    target_class = (nd.get("principal") or {}).get("agent_class")
                else:
                    nrec = self.ledger.get(nxt.decision_id) or {}
                    target_class = (nrec.get("principal") or {}).get("agent_class")
            if rec_resource.get("id") != f"agent:{target_class}":
                return bad("parent decision delegated to a different agent class", i)
            seen_ids.append(link.decision_id)

        own = policy.agent(req.principal.agent_class)
        # A remote agent bound through a peer-issued card is capped by that peer's ceiling.
        if v is not None and v.issuer is not None and v.issuer in peers:
            peer = peers[v.issuer]
            entries.append(_ChainEntry(f"peer:{peer.alias}", peer.ceiling))
            low = self._reputation_below(policy, v.subject)
            if low:
                return Outcome("deny", REASONS["reputation"], "reputation", None, detail=low), []
        entries.append(_ChainEntry(req.principal.agent_class, own.grant))
        return None, entries

    def _reputation_below(self, policy: Policy, subject: Any) -> Optional[str]:
        """Phase 3: a federated subject under ``federation.min_reputation`` is not engaged."""
        min_rep = float((policy.federation or {}).get("min_reputation", 0.0))
        if self.reputation is None or min_rep <= 0:
            return None
        if not isinstance(subject, str):
            return "subject unknown"
        score = self.reputation.score(subject)
        return f"score {score:.2f} < {min_rep:.2f}" if score < min_rep else None

    def _authorize(self, req: DecideRequest, policy: Policy, chain: list[_ChainEntry], v, now: datetime) -> Outcome:
        """Evaluate every grant in the chain; the agent's own grant first, for clear reasons."""
        own_index = len(chain) - 1
        order = [own_index] + list(range(own_index))
        escalation: Optional[Outcome] = None
        cap, verb = req.action.capability, req.action.verb
        if not validate_capability(cap):
            return Outcome("deny", REASONS["capability"], "capability", detail="malformed capability")
        cls = req.resource.classification
        if cls not in policy.levels:
            return Outcome("deny", REASONS["classification"], "classification", detail="unknown classification label")
        reach = normalize_reach(req.context.reach) if req.context.reach is not None else None
        if req.context.reach is not None and reach is None:
            return Outcome("deny", REASONS["reach"], "reach", detail="malformed reach")
        amount = req.context.amount
        tainted = req.context.tainted or bool(req.context.derived_from)

        for idx in order:
            entry = chain[idx]
            g = entry.grant
            is_own = idx == own_index
            link = None if is_own else idx

            def fail(axis: str, detail: Optional[str] = None) -> Outcome:
                reason = REASONS[axis] if is_own else REASONS["delegation"]
                return Outcome("deny", reason, axis, link, detail=detail if is_own else f"{entry.label}: {detail or REASONS[axis]}")

            # capability
            if not caps_allow(g.capabilities, cap, verb):
                if caps_allow(g.escalate_capabilities, cap, verb):
                    escalation = escalation or Outcome("escalate", REASONS["escalate"], "capability", link, detail=f"{entry.label}: capability requires human approval")
                else:
                    return fail("capability")
            # classification
            if g.ceiling is None or policy.rank(cls) > policy.rank(g.ceiling):
                return fail("classification")
            # reach
            if reach is None:
                if g.reach:
                    return fail("reach", "request did not state its reach")
            elif not any(reach_matches(p, reach) for p in g.reach):
                return fail("reach")
            # time
            if not g.time.allows(now):
                return fail("time")
            # spend
            if amount is not None and amount > 0:
                # No budget is no authority to spend, at every link of the chain.
                if g.budget is None:
                    return fail("spend", "no budget granted")
                if g.budget.currency != req.context.currency:
                    return fail("spend", "currency differs from budget")
                spent = self.state.spend.get((entry.label, g.budget.currency, _pk(g.budget.period, now)), Decimal(0))
                if amount > g.budget.limit - spent:
                    return fail("spend")
                if g.escalate_above is not None and amount > g.escalate_above:
                    escalation = escalation or Outcome("escalate", REASONS["escalate"], "spend", link, detail=f"{entry.label}: amount above escalation threshold")
            # provenance (Phases 1–2): authority never comes from content
            if tainted and any(capability_matches(p, cap) for p in g.tainted_escalate):
                escalation = escalation or Outcome("escalate", REASONS["escalate"], "provenance", link, detail=f"{entry.label}: action derived from untrusted content")
        return escalation or Outcome("allow", REASONS["allow"])

    def _redeem_approval(self, req: DecideRequest, outcome: Outcome, now: datetime) -> tuple[Outcome, Optional[str]]:
        esc = self.ledger.get_escalation(req.context.approval_id or "")
        if esc is None or esc["status"] != "approved":
            return Outcome("deny", REASONS["approval"], outcome.failed_axis, detail="approval is not in approved state"), None
        if esc["fingerprint"] != digest(request_fingerprint(req)):
            return Outcome("deny", REASONS["approval"], outcome.failed_axis, detail="approval was for a different request"), None
        if now >= datetime.fromisoformat(esc["expires_at"]):
            return Outcome("deny", REASONS["approval"], outcome.failed_axis, detail="approval expired"), None
        if not self.ledger.transition_escalation(esc["escalation_id"], "approved", "used", used_by=req.principal.agent_instance):
            return Outcome("deny", REASONS["approval"], outcome.failed_axis, detail="approval already used"), None
        return Outcome("allow", REASONS["approved"], detail=f"escalation {esc['escalation_id']}"), esc["decided_by"]


def _pk(period: str, now: datetime) -> str:
    key = period_key(period, now)
    return key if period == "total" else f"{period}:{key}"
