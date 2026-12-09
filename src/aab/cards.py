"""Signed agent cards.

An agent card says, under an issuer's Ed25519 signature: this agent key
belongs to this agent class (and optionally this exact version), published by
this node, valid in this window. It is the ``agent-card`` identity scheme
(Phase 0) and the unit of cross-node identity and discovery (Phase 3).

The issuer is a ``did:key``; a verifier trusts a card only if the issuer is in
its own trust store. Nothing in the card can add an issuer to that store.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Iterable, Optional

from .crypto import CryptoError, SigningKey, public_from_did_key, verify

CARD_TYPE = "aab-agent-card"
CARD_VERSION = 1
_MAX_CARD_FIELDS = {
    "type",
    "version",
    "issuer",
    "agent_class",
    "agent_version",
    "agent_key",
    "capabilities",
    "endpoints",
    "description",
    "issued_at",
    "expires_at",
    "signature",
}


class CardError(ValueError):
    """A card that is malformed, expired, tampered with, or untrusted."""


def _iso(t: datetime) -> str:
    return t.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def issue_card(
    issuer: SigningKey,
    *,
    agent_class: str,
    agent_key: str,
    agent_version: Optional[str] = None,
    capabilities: Iterable[str] = (),
    endpoints: Iterable[str] = (),
    description: str = "",
    lifetime: timedelta = timedelta(days=30),
    now: Optional[datetime] = None,
) -> dict:
    """Issue a card signed by ``issuer``. ``agent_key`` is the agent's did:key."""
    public_from_did_key(agent_key)  # validate
    now = now or datetime.now(timezone.utc)
    card: dict[str, Any] = {
        "type": CARD_TYPE,
        "version": CARD_VERSION,
        "issuer": issuer.did,
        "agent_class": agent_class,
        "agent_version": agent_version,
        "agent_key": agent_key,
        "capabilities": sorted(set(capabilities)),
        "endpoints": list(endpoints),
        "description": description[:500],
        "issued_at": _iso(now),
        "expires_at": _iso(now + lifetime),
    }
    card["signature"] = issuer.sign(card)
    return card


def _parse_time(value: Any) -> datetime:
    try:
        t = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError as exc:
        raise CardError("card timestamp is not ISO-8601") from exc
    if t.tzinfo is None:
        raise CardError("card timestamp lacks a timezone")
    return t


def verify_card(card: Any, trusted_issuers: Iterable[str], now: Optional[datetime] = None) -> dict:
    """Return the card if it is well formed, signed by a trusted issuer and current.

    Raises :class:`CardError` naming why not; distinguishes ``unsigned``,
    ``untrusted issuer`` and ``bad signature`` so discovery can quarantine
    unknown issuers separately from tampering.
    """
    if not isinstance(card, dict):
        raise CardError("card is not an object")
    if set(card) - _MAX_CARD_FIELDS:
        raise CardError("card has unknown fields")
    if card.get("type") != CARD_TYPE or card.get("version") != CARD_VERSION:
        raise CardError("not an AAB agent card")
    sig = card.get("signature")
    if not isinstance(sig, str) or not sig:
        raise CardError("unsigned")
    issuer = card.get("issuer")
    if not isinstance(issuer, str):
        raise CardError("card has no issuer")
    if issuer not in set(trusted_issuers):
        raise CardError("untrusted issuer")
    try:
        pub = public_from_did_key(issuer)
        public_from_did_key(card.get("agent_key", ""))
    except CryptoError as exc:
        raise CardError(f"invalid key in card: {exc}") from exc
    body = {k: v for k, v in card.items() if k != "signature"}
    if not verify(pub, body, sig):
        raise CardError("bad signature")
    now = now or datetime.now(timezone.utc)
    if not (_parse_time(card.get("issued_at")) <= now + timedelta(seconds=60)):
        raise CardError("card issued in the future")
    if now >= _parse_time(card.get("expires_at")):
        raise CardError("card expired")
    if not isinstance(card.get("agent_class"), str) or not card["agent_class"]:
        raise CardError("card has no agent_class")
    return card
