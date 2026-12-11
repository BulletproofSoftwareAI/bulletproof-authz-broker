"""Federation (Phase 3, PRD §6 Phase 3, App. B.4).

Independent operators each run a node; nodes pin each other by ``node_id``
(``federation.peers``). This module adds what peers exchange:

* **Published cards (F3.1, F3.4).** For each agent class under
  ``federation.publish`` the node issues signed agent cards (issuer = the node
  key) for the class's ``did:key`` identities, and serves them in
  ``/.well-known/aab-node.json`` and ``GET /v1/federation/cards``. A peer that
  pins this node trusts the cards as identity (the agent-card scheme), capped
  by that peer's local ceiling for this node.
* **Discovery (F3.4).** :meth:`Federation.ingest` takes a peer's node
  document: the document must be signed by a pinned node, and every card in it
  must be issued by that same node and verify. Everything else — unknown node,
  unsigned, tampered, expired, a card vouching for another issuer — is
  quarantined and recorded, never added to the directory.
* **Reputation.** A peer (or this node) submits a signed report about a
  subject (an agent's public key). It must carry one of the reporter's own
  signed decisions about that subject — evidence of an actual interaction —
  and a decision may be reported once. Reports are weighted by the reporter's
  local ``trust``, capped per reporter per day (``report_quota_per_day``), and
  scored as a Beta(1, 1) posterior: unknown subjects score 0.5. Under
  ``federation.min_reputation``, the PDP denies engagement with a federated
  subject (engine ``_reputation_below``). All reports are ledger records, so
  scores rebuild from the ledger.
* **Cross-node evidence (F3.5).** :func:`reconstruct` joins two or more
  nodes' ledger exports — each verified against its node's key first — into
  the trail of one cross-org interaction, following delegation links across
  nodes, and reports any referenced decision that is missing.

Local policy always decides (F3.3): nothing here grants authority. A peer's
card proves identity; its ceiling bounds it; the local grant authorizes.
"""

from __future__ import annotations

import heapq
import json
import threading
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable, Optional

import httpx
from fastapi import APIRouter, Depends, HTTPException, Query, Request

from .attribution import attributed_principal
from .canonical import without
from .cards import CardError, issue_card, verify_card
from .crypto import CryptoError, public_from_did_key, verify
from .grant import capability_matches
from .ledger import verify_records
from .logsafe import get_logger, lg
from .peers import PortableDecisionError, verify_portable_decision

logger = get_logger(__name__)

REPORT_TYPE = "aab-reputation-report"
NODE_DOC_TYPE = "aab-node"
MAX_NODE_DOC_BYTES = 1_000_000
OUTCOMES = ("positive", "negative")


class FederationError(ValueError):
    pass


def _iso(t: datetime) -> str:
    return t.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_time(v: Any) -> datetime:
    t = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    if t.tzinfo is None:
        raise ValueError("timestamp lacks a timezone")
    return t


# --- reputation ----------------------------------------------------------------------


class Reputation:
    """Scores from signed, evidence-backed, rate-limited reports."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._pos: dict[str, float] = defaultdict(float)
        self._neg: dict[str, float] = defaultdict(float)
        self._per_day: dict[tuple[str, str], int] = defaultdict(int)

    def add(self, subject: str, outcome: str, weight: float, reporter: str, day: str) -> None:
        with self._lock:
            (self._pos if outcome == "positive" else self._neg)[subject] += weight
            self._per_day[(reporter, day)] += 1

    def count_today(self, reporter: str, day: str) -> int:
        with self._lock:
            return self._per_day[(reporter, day)]

    def score(self, subject: str) -> float:
        with self._lock:
            p, n = self._pos.get(subject, 0.0), self._neg.get(subject, 0.0)
        return (1.0 + p) / (2.0 + p + n)

    def detail(self, subject: str) -> dict:
        with self._lock:
            p, n = self._pos.get(subject, 0.0), self._neg.get(subject, 0.0)
        return {"subject": subject, "score": round((1.0 + p) / (2.0 + p + n), 4), "positive_weight": p, "negative_weight": n}


def make_report(key, *, subject: str, decision: dict, outcome: str, reason: str = "", now: Optional[datetime] = None) -> dict:
    """Build a signed reputation report (the reporter is ``key``'s node)."""
    if outcome not in OUTCOMES:
        raise FederationError(f"outcome must be one of {OUTCOMES}")
    body = {
        "type": REPORT_TYPE,
        "version": 1,
        "reporter": key.did,
        "subject": subject,
        "outcome": outcome,
        "reason": reason[:200],
        "decision": decision,
        "issued_at": _iso(now or datetime.now(timezone.utc)),
    }
    body["signature"] = key.sign(body)
    return body


# --- the federation layer -------------------------------------------------------------


@dataclass
class DirectoryEntry:
    node_id: str
    peer: str
    card: dict


@dataclass
class Federation:
    plane: Any
    directory: dict[str, DirectoryEntry] = field(default_factory=dict)  # agent_key -> entry
    quarantine: list[dict] = field(default_factory=list)
    reputation: Reputation = field(default_factory=Reputation)

    def __post_init__(self) -> None:
        self._lock = threading.Lock()
        self._cards_cache: tuple[str, datetime, list[dict]] | None = None
        self.plane.reputation = self.reputation
        self.plane.federation = self
        self._rebuild()

    # policy helpers
    @property
    def _fed(self) -> dict:
        return self.plane.policy.federation or {}

    def _now(self) -> datetime:
        return self.plane.clock()

    # --- publishing -----------------------------------------------------------

    def published_cards(self) -> list[dict]:
        """Cards for ``federation.publish``, issued by this node; reissued before they lapse."""
        policy = self.plane.policy
        now = self._now()
        with self._lock:
            c = self._cards_cache
            if c and c[0] == policy.digest and c[1] > now + timedelta(days=1):
                return list(c[2])
            cards, soonest = [], now + timedelta(days=90)
            for cls, entry in sorted((self._fed.get("publish") or {}).items()):
                entry = entry or {}
                agent = policy.agent(cls)
                lifetime = timedelta(days=int(entry.get("lifetime_days", 7)))
                for ident in sorted(agent.identities):
                    if not ident.startswith("did:key:"):
                        continue  # only key-bound identities can be carried in a card
                    versions = sorted(agent.versions) or [None]
                    for ver in versions:
                        cards.append(
                            issue_card(
                                self.plane.key,
                                agent_class=cls,
                                agent_key=ident,
                                agent_version=ver,
                                capabilities=entry.get("capabilities") or sorted(agent.grant.capabilities),
                                endpoints=entry.get("endpoints") or [],
                                description=str(entry.get("description", agent.description)),
                                lifetime=lifetime,
                                now=now,
                            )
                        )
                        soonest = min(soonest, now + lifetime)
            self._cards_cache = (policy.digest, soonest, cards)
            return list(cards)

    # --- discovery ------------------------------------------------------------

    def _quarantine(self, source: str, reason: str, item: Any) -> None:
        entry = {"at": _iso(self._now()), "source": source[:200], "reason": reason[:200], "issuer": (item or {}).get("issuer") if isinstance(item, dict) else None}
        with self._lock:
            self.quarantine.append(entry)
            del self.quarantine[:-1000]
        self.plane.ledger.append(
            "observation",
            {"action": {"capability": "aab.federation", "verb": "quarantine"}, "detail": entry, "pep": "federation"},
        )

    def ingest(self, doc: Any, source: str = "peer") -> dict:
        """Verify a peer's node document; add good cards to the directory, quarantine the rest."""
        peers = self.plane.peers
        if not isinstance(doc, dict) or doc.get("type") != NODE_DOC_TYPE:
            self._quarantine(source, "not an aab-node document", None)
            return {"accepted": 0, "quarantined": 1}
        node = doc.get("node_id")
        if not isinstance(node, str) or node not in peers:
            self._quarantine(source, "unknown node", {"issuer": node if isinstance(node, str) else None})
            return {"accepted": 0, "quarantined": 1}
        sig = doc.get("signature")
        try:
            ok = isinstance(sig, str) and verify(public_from_did_key(node), without(doc, "signature"), sig)
        except CryptoError:
            ok = False
        if not ok:
            self._quarantine(source, "node document signature does not verify", {"issuer": node})
            return {"accepted": 0, "quarantined": 1}
        cards = doc.get("cards")
        if not isinstance(cards, list):
            cards = []
        accepted = quarantined = 0
        now = self._now()
        fresh: dict[str, DirectoryEntry] = {}
        for card in cards[:1000]:
            try:
                # A node vouches only for its own agents.
                verify_card(card, (node,), now)
            except CardError as exc:
                self._quarantine(source, f"card: {exc}", card)
                quarantined += 1
                continue
            fresh[card["agent_key"]] = DirectoryEntry(node, peers[node].alias, card)
            accepted += 1
        with self._lock:
            for k in [k for k, e in self.directory.items() if e.node_id == node]:
                del self.directory[k]  # the document is the node's full, current list
            self.directory.update(fresh)
        self.plane.ledger.append(
            "observation",
            {
                "action": {"capability": "aab.federation", "verb": "discover"},
                "detail": {"node_id": node, "accepted": accepted, "quarantined": quarantined},
                "pep": "federation",
            },
        )
        return {"accepted": accepted, "quarantined": quarantined}

    def fetch(self, transport: Optional[httpx.BaseTransport] = None, timeout_s: float = 5.0) -> dict:
        """Fetch every pinned peer's node document over https and ingest it."""
        out = {}
        for node_id, peer in sorted(self.plane.peers.items()):
            if not peer.endpoint:
                continue
            url = peer.endpoint.rstrip("/") + "/.well-known/aab-node.json"
            try:
                with httpx.Client(timeout=timeout_s, transport=transport, follow_redirects=False) as c:
                    r = c.get(url)
                if r.status_code != 200 or len(r.content) > MAX_NODE_DOC_BYTES:
                    raise FederationError(f"HTTP {r.status_code}")
                doc = r.json()
            except (httpx.HTTPError, ValueError, FederationError) as exc:
                logger.warning("discovery from %s failed: %s", lg(peer.alias), lg(exc))
                out[peer.alias] = {"error": type(exc).__name__}
                continue
            if isinstance(doc, dict) and doc.get("node_id") != node_id:
                self._quarantine(url, "node document is for a different node", {"issuer": doc.get("node_id")})
                out[peer.alias] = {"accepted": 0, "quarantined": 1}
                continue
            out[peer.alias] = self.ingest(doc, url)
        return out

    def find(self, capability: Optional[str] = None) -> list[dict]:
        now = self._now()
        with self._lock:
            entries = list(self.directory.values())
        out = []
        for e in entries:
            try:
                verify_card(e.card, (e.node_id,), now)  # still current?
            except CardError:
                continue
            if capability and not any(capability_matches(p, capability) or p == capability for p in e.card.get("capabilities", [])):
                continue
            out.append({"peer": e.peer, "node_id": e.node_id, "card": e.card, "reputation": self.reputation.score(e.card["agent_key"])})
        return sorted(out, key=lambda x: (x["peer"], x["card"]["agent_class"], x["card"]["agent_key"]))

    # --- reputation -------------------------------------------------------------

    def submit_report(self, report: Any) -> dict:
        """Verify and record a reputation report. Raises FederationError naming why not."""
        if not isinstance(report, dict) or report.get("type") != REPORT_TYPE or report.get("version") != 1:
            raise FederationError("not a reputation report")
        if set(report) - {"type", "version", "reporter", "subject", "outcome", "reason", "decision", "issued_at", "signature"}:
            raise FederationError("report has unknown fields")
        reporter, subject = report.get("reporter"), report.get("subject")
        me = self.plane.node_id
        peers = self.plane.peers
        if reporter != me and reporter not in peers:
            raise FederationError("reporter is not a pinned peer")
        sig = report.get("signature")
        try:
            if not (isinstance(sig, str) and verify(public_from_did_key(reporter), without(report, "signature"), sig)):
                raise FederationError("report signature does not verify")
        except CryptoError:
            raise FederationError("report signature does not verify") from None
        if report.get("outcome") not in OUTCOMES or not isinstance(subject, str) or not 0 < len(subject) <= 2048:
            raise FederationError("report needs a subject and an outcome")
        now = self._now()
        try:
            issued = _parse_time(report.get("issued_at"))
        except ValueError:
            raise FederationError("report has no valid issued_at") from None
        max_age = timedelta(days=int(self._fed.get("report_max_age_days", 30)))
        if issued > now + timedelta(seconds=60) or now - issued > max_age:
            raise FederationError("report is too old or from the future")
        decision = report.get("decision")
        # Evidence: one of the reporter's own signed decisions about this subject.
        try:
            verify_portable_decision(decision, peers, now, self_node=me, max_age_s=int(max_age.total_seconds()))
        except PortableDecisionError as exc:
            raise FederationError(f"evidence: {exc}") from None
        if decision.get("node_id") != reporter:
            raise FederationError("evidence must be a decision issued by the reporter")
        if decision.get("subject") != subject:
            raise FederationError("evidence decision is about a different subject")
        day = now.strftime("%Y-%m-%d")
        quota = int(self._fed.get("report_quota_per_day", 100))
        if self.reputation.count_today(reporter, day) >= quota:
            raise FederationError("reporter's daily report quota is spent")
        did = str(decision.get("decision_id"))
        if not self.plane.ledger.claim_nonce("reputation", f"{reporter}|{did}", now.timestamp() + max_age.total_seconds() * 2, now.timestamp()):
            raise FederationError("this decision has already been reported")
        weight = 1.0 if reporter == me else float(peers[reporter].trust)
        rec = self.plane.ledger.append(
            "observation",
            {
                "action": {"capability": "aab.reputation", "verb": "report"},
                "detail": {
                    "reporter": reporter,
                    "subject": subject,
                    "outcome": report["outcome"],
                    "weight": f"{weight:.6f}",  # the ledger takes no floats
                    "evidence": did,
                    "day": day,
                    "reason": str(report.get("reason", ""))[:200],
                },
                "pep": "federation",
            },
        )
        self.reputation.add(subject, report["outcome"], weight, reporter, day)
        return {"recorded": rec["decision_id"], **self.reputation.detail(subject)}

    def _rebuild(self) -> None:
        for rec in self.plane.ledger.iter_kind("observation"):
            if (rec.get("action") or {}) == {"capability": "aab.reputation", "verb": "report"}:
                d = rec.get("detail") or {}
                try:
                    self.reputation.add(d["subject"], d["outcome"], float(d["weight"]), d["reporter"], d["day"])
                except (KeyError, TypeError, ValueError):
                    continue


# --- cross-node evidence (F3.5) ----------------------------------------------------------


def reconstruct(trails: dict[str, Iterable[dict]], decision_id: str) -> dict:
    """Join several nodes' ledger exports into the trail of one interaction.

    ``trails`` maps node_id -> that node's records in sequence order (a full
    export, so the hash chain can be checked). Each trail is verified against
    its node's key first; a trail that fails verification is refused.

    Returns ``{"root": id, "steps": [...], "missing": [...]}`` where steps are
    every decision linked to ``decision_id`` through delegation links, on any
    node, each parent before its children (then by time), each naming the
    node that recorded it.
    """
    index: dict[str, tuple[str, dict]] = {}
    for node_id, records in trails.items():
        records = list(records)
        result = verify_records(records, public_from_did_key(node_id))
        if not result["ok"]:
            raise FederationError(f"ledger of {node_id} does not verify: {result['reason']} at seq {result['first_bad_seq']}")
        for r in records:
            if r.get("kind") == "decision":
                index[r["decision_id"]] = (node_id, r)
    if decision_id not in index:
        raise FederationError("decision not found in any trail")

    def parents(rec: dict) -> list[str]:
        return list(rec.get("delegation_chain") or [])

    children: dict[str, list[str]] = defaultdict(list)
    for did, (_, r) in index.items():
        chain = parents(r)
        if chain:
            children[chain[-1]].append(did)

    seen: set[str] = set()
    missing: list[str] = []
    todo = [decision_id]
    # Walk up to the root first. Records from several nodes are only
    # individually chained, so guard against a cycle across trails.
    up: set[str] = set()
    while True:
        if todo[0] in up:
            raise FederationError("delegation links form a cycle across trails")
        up.add(todo[0])
        node, rec = index[todo[0]]
        chain = parents(rec)
        if not chain:
            break
        if chain[-1] not in index:
            missing.append(chain[-1])
            break
        todo = [chain[-1]]
    root = todo[0]
    stack = [root]
    steps = []
    while stack:
        did = stack.pop()
        if did in seen:
            continue
        seen.add(did)
        node, rec = index[did]
        chain = parents(rec)
        nodes = rec.get("delegation_nodes") or [None] * len(chain)
        for pid, pnode in zip(chain, nodes):
            if pid not in index and pid not in missing:
                missing.append(pid)
            elif pid in index and pnode and index[pid][0] != pnode:
                raise FederationError(f"decision {did} names {pid} on {pnode}, but it was recorded by {index[pid][0]}")
        steps.append(
            {
                "node_id": node,
                "decision_id": did,
                "ts": rec.get("ts"),
                "parent": chain[-1] if chain else None,
                # A caller whose claim did not hold is not named as the agent it claimed (aab.attribution).
                "principal": {k: attributed_principal(rec).get(k) for k in ("agent_class", "agent_instance")},
                "action": rec.get("action"),
                "resource": rec.get("resource"),
                "decision": rec.get("decision"),
                "reason": rec.get("reason"),
                "policy_version": rec.get("policy_version"),
            }
        )
        stack.extend(children.get(did, []))
    return {"root": root, "steps": _causal_order(steps), "missing": missing}


def _causal_order(steps: list[dict]) -> list[dict]:
    """Order steps so every parent comes before its children.

    ``ts`` has millisecond precision and ids are ULIDs, so two decisions in
    the same millisecond would otherwise fall back to the random part of their
    ids (and clocks on two nodes can disagree outright). This is a topological
    sort over the parent links; ``(ts, decision_id)`` only breaks ties among
    steps that are ready at the same time, so the order is deterministic. A
    step whose parent is not among the steps (missing from every trail) is
    ready from the start.
    """
    by_id = {s["decision_id"]: s for s in steps}
    kids: dict[str, list[str]] = defaultdict(list)
    ready: list[tuple[str, str]] = []
    for s in steps:
        if s["parent"] in by_id:
            kids[s["parent"]].append(s["decision_id"])
        else:
            heapq.heappush(ready, (s["ts"] or "", s["decision_id"]))
    out: list[dict] = []
    while ready:
        _, did = heapq.heappop(ready)
        out.append(by_id[did])
        for kid in kids.get(did, ()):
            heapq.heappush(ready, (by_id[kid]["ts"] or "", kid))
    if len(out) != len(steps):  # each step has one parent link, so only a cycle lands here
        raise FederationError("delegation links form a cycle across trails")
    return out


def load_export(path: str) -> list[dict]:
    """Read a ledger export (JSON lines, as written by ``aab export``)."""
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


# --- HTTP ------------------------------------------------------------------------------


def federation_router(plane, transport: Optional[httpx.BaseTransport] = None):
    """Endpoints for Phase 3. Mounted by ``app_from_env`` and the tests."""
    from .server import role_dependency  # late: server imports this module lazily too

    fed = getattr(plane, "federation", None) or Federation(plane)
    router = APIRouter()

    @router.get("/v1/federation/cards")
    def cards() -> dict:
        return {"node_id": plane.node_id, "cards": fed.published_cards()}

    @router.post("/v1/federation/reports")
    async def report(request: Request) -> dict:
        raw = await request.body()
        if len(raw) > 32_768:
            raise HTTPException(413, "report too large")
        try:
            body = json.loads(raw)
        except ValueError:
            raise HTTPException(422, "report is not JSON") from None
        try:
            return fed.submit_report(body)
        except FederationError as exc:
            raise HTTPException(422, str(exc)) from None

    @router.get("/v1/federation/reputation")
    def reputation(subject: str = Query(..., min_length=1, max_length=2048), _c=Depends(role_dependency("pep", "operator", "auditor"))) -> dict:
        return fed.reputation.detail(subject)

    @router.get("/v1/federation/directory")
    def directory(capability: Optional[str] = Query(None, max_length=200), _c=Depends(role_dependency("pep", "operator", "auditor"))) -> dict:
        return {"agents": fed.find(capability)}

    @router.get("/v1/federation/quarantine")
    def quarantine(_c=Depends(role_dependency("operator", "auditor"))) -> dict:
        return {"items": list(fed.quarantine)}

    @router.post("/v1/federation/discover")
    def discover(_c=Depends(role_dependency("operator"))) -> dict:
        return {"peers": fed.fetch(transport)}

    return router
