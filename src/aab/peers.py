"""Federation peers and portable decisions (Phase 3, F3.1–F3.3).

A peer is another operator's node, pinned by its ``node_id`` (the did:key of
its signing key). Its ``ceiling`` is a grant: the most any of that node's
agents may ever do here, whatever local grant they are bound to. Local policy
always decides; a peer's signature proves what the peer decided, never what
this node must allow (F3.3: no node accepts another's authority blindly).

A *portable decision* is a decision response as returned by ``/v1/decide``:
self-describing (who, what, on what), signed by the issuing node, verifiable
anywhere that pins that node's key (F3.2).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

from .canonical import without
from .crypto import CryptoError, public_from_did_key, verify
from .grant import Grant
from .policy import PolicyError, parse_grant


@dataclass(frozen=True)
class Peer:
    alias: str
    node_id: str
    endpoint: Optional[str]
    ceiling: Grant
    trust: float


def parse_peers(federation: dict, levels: tuple[str, ...]) -> dict[str, Peer]:
    """``federation.peers`` -> {node_id: Peer}; validated at policy load."""
    peers: dict[str, Peer] = {}
    raw = (federation or {}).get("peers") or {}
    if not isinstance(raw, dict):
        raise PolicyError("federation.peers must map alias -> peer")
    for alias, p in raw.items():
        where = f"federation.peers.{alias}"
        if not isinstance(p, dict) or set(p) - {"node_id", "endpoint", "ceiling", "trust"} or "node_id" not in p:
            raise PolicyError(f"{where}: needs node_id; allowed keys node_id, endpoint, ceiling, trust")
        try:
            public_from_did_key(p["node_id"])
        except CryptoError as exc:
            raise PolicyError(f"{where}.node_id: {exc}") from exc
        trust = p.get("trust", 1.0)
        if isinstance(trust, bool) or not isinstance(trust, (int, float)) or not 0 <= trust <= 1:
            raise PolicyError(f"{where}.trust must be a number in [0, 1]")
        endpoint = p.get("endpoint")
        if endpoint is not None and (not isinstance(endpoint, str) or not endpoint.startswith("https://")):
            raise PolicyError(f"{where}.endpoint must be an https:// URL")
        if p["node_id"] in peers:
            raise PolicyError(f"{where}: node_id listed twice")
        peers[p["node_id"]] = Peer(str(alias), p["node_id"], endpoint, parse_grant(p.get("ceiling"), f"{where}.ceiling", levels), float(trust))
    return peers


class PortableDecisionError(ValueError):
    pass


def verify_portable_decision(
    decision: Any,
    peers: dict[str, Peer],
    now: Optional[datetime] = None,
    *,
    self_node: Optional[str] = None,
    max_age_s: Optional[int] = None,
) -> dict:
    """Verify a signed decision issued by a pinned peer (or by this node).

    Checks the signature against the pinned key of ``decision.node_id``, then
    freshness: by default the decision's own ``expires_at``; with
    ``max_age_s`` (a delegation link), ``issued_at + max_age_s`` instead, since
    a delegation outlives the seconds-long validity of a PEP decision.
    """
    if not isinstance(decision, dict):
        raise PortableDecisionError("decision is not an object")
    node = decision.get("node_id")
    if not isinstance(node, str):
        raise PortableDecisionError("decision has no node_id")
    if node not in peers and node != self_node:
        raise PortableDecisionError("decision issued by an unknown node")
    sig = decision.get("signature")
    if not isinstance(sig, str):
        raise PortableDecisionError("decision is unsigned")
    try:
        pub = public_from_did_key(node)
    except CryptoError as exc:
        raise PortableDecisionError(str(exc)) from exc
    if not verify(pub, without(decision, "signature"), sig):
        raise PortableDecisionError("decision signature does not verify")
    now = now or datetime.now(timezone.utc)
    field_name = "issued_at" if max_age_s is not None else "expires_at"
    try:
        t = datetime.fromisoformat(str(decision.get(field_name)).replace("Z", "+00:00"))
    except ValueError as exc:
        raise PortableDecisionError(f"decision has no valid {field_name}") from exc
    if t.tzinfo is None:
        raise PortableDecisionError(f"decision {field_name} lacks a timezone")
    if max_age_s is not None:
        if (now - t).total_seconds() > max_age_s or t > now + timedelta(seconds=60):
            raise PortableDecisionError("decision too old for delegation")
    elif now >= t:
        raise PortableDecisionError("decision expired")
    return decision
