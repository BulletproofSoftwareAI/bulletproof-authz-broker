"""The PEP contract (PRD App. A.5), as a library.

* Every consequential call blocks on ``/v1/decide`` before it executes.
* The PEP trusts only the control plane's signed decision: the signature must
  verify against the *pinned* node key, the decision must be for *this*
  request (``request_digest``), unexpired, and the PEP must be able to fulfil
  every obligation — otherwise the decision is treated as deny.
* On PDP timeout or unavailability it fails closed for consequential
  actions, journals the outage locally, and reports it to the PDP when it is
  reachable again, so the denial and the outage are both recorded.
* Credentials from obligations are redeemed by the PEP and handed only to the
  injector at the transport boundary; they are never returned to the agent.
"""

from __future__ import annotations

import json
import os
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Optional, Union

import httpx

from ..canonical import digest, without
from ..crypto import CryptoError, public_from_did_key, verify
from ..models import DecideRequest, request_digest_body

UNAVAILABLE = "broker unavailable"
UNVERIFIED = "decision failed verification"
UNFULFILLABLE = "obligation cannot be fulfilled"


@dataclass
class Decision:
    decision: str
    reason: str
    raw: dict = field(default_factory=dict)
    fail_closed: bool = False

    @property
    def allowed(self) -> bool:
        return self.decision == "allow"

    @property
    def decision_id(self) -> Optional[str]:
        return self.raw.get("decision_id")

    @property
    def escalation_id(self) -> Optional[str]:
        return self.raw.get("escalation_id")

    @property
    def obligations(self) -> list[dict]:
        return list(self.raw.get("obligations") or [])

    def delegation_link(self, agent_instance: str) -> dict:
        """The link a child presents to act on behalf of this decision's principal."""
        return {"agent_instance": agent_instance, "decision_id": self.decision_id}


def _now() -> datetime:
    return datetime.now(timezone.utc)


def verify_decision(raw: Any, req: DecideRequest, node_id: str, supported_obligations: frozenset[str], now: Optional[datetime] = None) -> Decision:
    """Check a PDP response before acting on it; any failure is a deny."""
    if not isinstance(raw, dict):
        return Decision("deny", UNVERIFIED)
    try:
        pub = public_from_did_key(node_id)
    except CryptoError:
        return Decision("deny", UNVERIFIED)
    sig = raw.get("signature")
    if raw.get("node_id") != node_id or not isinstance(sig, str) or not verify(pub, without(raw, "signature"), sig):
        return Decision("deny", UNVERIFIED, raw)
    if raw.get("request_digest") != digest(request_digest_body(req)):
        return Decision("deny", UNVERIFIED, raw)
    try:
        exp = datetime.fromisoformat(str(raw.get("expires_at")))
    except ValueError:
        return Decision("deny", UNVERIFIED, raw)
    if exp.tzinfo is None or (now or _now()) >= exp:
        return Decision("deny", UNVERIFIED, raw)
    verdict = raw.get("decision")
    if verdict not in ("allow", "deny", "escalate"):
        return Decision("deny", UNVERIFIED, raw)
    if verdict == "allow":
        for ob in raw.get("obligations") or []:
            if not isinstance(ob, dict) or ob.get("type") not in supported_obligations:
                # A PEP that cannot do what the allow requires must not act on it.
                return Decision("deny", UNFULFILLABLE, raw)
    return Decision(verdict, str(raw.get("reason", "")), raw)


class OutageJournal:
    """Local, append-only record of PDP outages; flushed to the PDP on recovery."""

    def __init__(self, path: Optional[Union[str, Path]] = None):
        self.path = Path(path) if path else None
        self._lock = threading.Lock()
        self.open: Optional[dict] = None

    def failure(self, error: str, consequential: bool) -> None:
        with self._lock:
            if self.open is None:
                self.open = {"started_at": _now().isoformat(), "denied_count": 0, "consequential_denied": 0, "error": error[:200]}
            self.open["denied_count"] += 1
            if consequential:
                self.open["consequential_denied"] += 1
            self._persist({"event": "pdp_unavailable", "at": _now().isoformat(), "error": error[:200], "consequential": consequential})

    def recovered(self) -> Optional[dict]:
        with self._lock:
            if self.open is None:
                return None
            rep = dict(self.open, ended_at=_now().isoformat())
            self.open = None
            self._persist({"event": "pdp_recovered", **rep})
            return rep

    def _persist(self, entry: dict) -> None:
        if self.path is None:
            return
        with open(self.path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, separators=(",", ":")) + "\n")


class PepClient:
    """Synchronous PEP. Thread-safe."""

    def __init__(
        self,
        url: str,
        token: str,
        node_id: str,
        *,
        timeout_s: float = 0.5,
        journal: Optional[OutageJournal] = None,
        supported_obligations: frozenset[str] = frozenset({"inject_credential"}),
        transport: Optional[httpx.BaseTransport] = None,
        clock: Callable[[], datetime] = _now,
    ):
        public_from_did_key(node_id)
        self.clock = clock  # pin must be a valid node id
        self.node_id = node_id
        self.supported = supported_obligations
        self.journal = journal or OutageJournal()
        self._http = httpx.Client(base_url=url.rstrip("/"), headers={"Authorization": f"Bearer {token}"}, timeout=timeout_s, transport=transport)

    @classmethod
    def from_env(cls, **kw: Any) -> "PepClient":
        return cls(os.environ["AAB_URL"], os.environ["AAB_PEP_TOKEN"], os.environ["AAB_NODE_ID"], timeout_s=float(os.environ.get("AAB_TIMEOUT_S", "0.5")), journal=OutageJournal(os.environ.get("AAB_OUTAGE_JOURNAL")), **kw)

    def decide(self, req: Union[DecideRequest, dict], *, consequential: bool = True) -> Decision:
        req = req if isinstance(req, DecideRequest) else DecideRequest.model_validate(req)
        try:
            r = self._http.post("/v1/decide", json=req.model_dump(mode="json", exclude_none=True))
        except httpx.HTTPError as exc:
            return self._unavailable(type(exc).__name__, consequential)
        if r.status_code >= 500 or r.status_code in (401, 403, 429):
            return self._unavailable(f"HTTP {r.status_code}", consequential)
        if r.status_code != 200:
            return Decision("deny", f"request rejected by PDP (HTTP {r.status_code})")
        self._recovered()
        try:
            raw = r.json()
        except ValueError:
            return Decision("deny", UNVERIFIED)
        return verify_decision(raw, req, self.node_id, self.supported, self.clock())

    def _unavailable(self, error: str, consequential: bool) -> Decision:
        self.journal.failure(error, consequential)
        if consequential:
            return Decision("deny", UNAVAILABLE, fail_closed=True)
        # PRD §7 requires fail-closed for consequential actions only. A
        # non-consequential call proceeds, and the outage journal records it.
        return Decision("allow", UNAVAILABLE, fail_closed=False)

    def _recovered(self) -> None:
        rep = self.journal.recovered()
        if rep:
            try:
                self._http.post("/v1/outages", json=rep)
            except httpx.HTTPError:
                pass

    def redeem(self, decision: Decision, obligation: dict) -> dict:
        """Fetch the brokered credential for an obligation. For the injector only."""
        r = self._http.post("/v1/credentials/redeem", json={"decision_id": decision.decision_id, "credential_id": obligation["credential_id"]})
        if r.status_code != 200:
            raise PermissionError(f"credential redemption refused (HTTP {r.status_code})")
        return r.json()

    def observe(self, decision_id: Optional[str], obs_type: str, detail: dict) -> None:
        """Record what the PEP saw (best effort; the decision itself is already recorded)."""
        try:
            self._http.post("/v1/observations", json={"decision_id": decision_id, "type": obs_type, "detail": detail})
        except httpx.HTTPError:
            pass


def inject_headers(credential: dict, mode: str) -> dict[str, str]:
    """Headers carrying a redeemed credential, for the outgoing call only."""
    material = credential.get("credential") or {}
    token = material.get("token") or material.get("access_token") or material.get("svid") or material.get("password")
    if not isinstance(token, str):
        raise PermissionError("credential has no injectable token")
    if mode == "authorization_bearer":
        return {"Authorization": f"Bearer {token}"}
    if mode == "header":
        return {"X-Brokered-Credential": token}
    raise PermissionError(f"inject mode {mode} is not supported by this injector")
