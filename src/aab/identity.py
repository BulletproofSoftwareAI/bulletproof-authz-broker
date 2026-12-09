"""Identity consumption (PRD §5.1, F0.6). AAB verifies identities; it issues none.

Accepted schemes
----------------
``spiffe``
    * a JWT-SVID (compact JWS) whose ``sub`` is the SPIFFE ID, verified against
      the trust domain's JWT bundle (JWKS), with ``aud`` containing the PDP
      audience and a future ``exp``; or
    * an X.509-SVID chain (PEM, leaf first) verified against the trust
      domain's X.509 bundle. A certificate is public, so presenting one proves
      nothing by itself: this form is accepted only from a PEP whose token
      carries the ``attest_x509`` role, i.e. a PEP that terminated mTLS with
      the agent and is vouching for that handshake.
``did``
    ``did:key`` (Ed25519) with a proof-of-possession JWS signed by that key.
``agent-card``
    A signed agent card from a trusted issuer (see :mod:`aab.cards`) plus a
    proof-of-possession JWS signed by the card's ``agent_key``.

Proof-of-possession JWS claims (``did`` and ``agent-card``)
    ``iss``/``sub`` = the agent's did:key, ``aud`` = the PDP audience,
    ``iat``, ``exp`` (lifetime <= ``identity.proof_max_age_s``),
    ``agent_instance`` = the principal's instance. Optional ``request_digest``
    binds the proof to one exact request.

Binding
    A verified identity yields binding keys (the SPIFFE ID, the DID, or
    ``card-issuer:<issuer did>``). The principal's ``agent_class`` is accepted
    only if one of them is listed in that class's ``identities`` in policy —
    a verified identity claiming a class it is not bound to is denied.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from cryptography import x509
from cryptography.x509.oid import ExtensionOID

from .cards import CardError, verify_card
from .crypto import CryptoError, jws_verify, public_from_did_key
from .models import Identity, Principal

_SPIFFE_RE = re.compile(r"^spiffe://([a-z0-9._-]{1,255})(/[A-Za-z0-9._~!$&'()*+,;=:@%/-]{0,2048})?$")
CLOCK_SKEW_S = 60


class IdentityError(ValueError):
    """The presented identity did not verify. The message is safe to record."""


@dataclass(frozen=True)
class VerifiedIdentity:
    scheme: str
    subject: str
    bindings: frozenset[str]
    attested_class: Optional[str] = None
    attested_version: Optional[str] = None
    issuer: Optional[str] = None
    claims: dict = field(default_factory=dict, hash=False, compare=False)


@dataclass
class TrustDomain:
    name: str
    jwt_keys: list[dict]
    x509_roots: list[x509.Certificate]


class IdentityVerifier:
    """Built from the policy's ``identity`` section; validated at load."""

    def __init__(self, cfg: dict, extra_card_issuers: tuple[str, ...] = (), base_dir: Optional[Path] = None):
        cfg = cfg or {}
        self.audience: str = cfg.get("audience", "aab")
        if not isinstance(self.audience, str) or not self.audience:
            raise IdentityError("identity.audience must be a non-empty string")
        self.max_age_s: int = int(cfg.get("proof_max_age_s", 300))
        if not 1 <= self.max_age_s <= 3600:
            raise IdentityError("identity.proof_max_age_s must be in [1, 3600]")
        self.trust_domains: dict[str, TrustDomain] = {}
        sp = cfg.get("spiffe") or {}
        for td_name, td in (sp.get("trust_domains") or {}).items():
            if not re.match(r"^[a-z0-9._-]{1,255}$", str(td_name)):
                raise IdentityError(f"invalid SPIFFE trust domain {td_name!r}")
            jwt_keys: list[dict] = []
            roots: list[x509.Certificate] = []
            if td.get("jwt_bundle"):
                import json

                doc = json.loads(_resolve(td["jwt_bundle"], base_dir).read_text())
                jwt_keys = list(doc.get("keys", [])) if isinstance(doc, dict) else []
                if not jwt_keys:
                    raise IdentityError(f"JWT bundle for {td_name} has no keys")
            if td.get("x509_bundle"):
                roots = x509.load_pem_x509_certificates(_resolve(td["x509_bundle"], base_dir).read_bytes())
            if td.get("jwks") and isinstance(td["jwks"], dict):  # inline (tests, small deployments)
                jwt_keys.extend(td["jwks"].get("keys", []))
            self.trust_domains[td_name] = TrustDomain(td_name, jwt_keys, roots)
        ac = cfg.get("agent_card") or {}
        issuers = ac.get("issuers") or []
        if not isinstance(issuers, list):
            raise IdentityError("identity.agent_card.issuers must be a list of did:key issuers")
        for i in issuers:
            try:
                public_from_did_key(i)
            except CryptoError as exc:
                raise IdentityError(f"identity.agent_card.issuers: {i!r}: {exc}") from exc
        self.card_issuers: tuple[str, ...] = tuple(issuers) + tuple(extra_card_issuers)
        did_cfg = cfg.get("did") or {}
        methods = did_cfg.get("methods", ["key"])
        if methods != ["key"]:
            raise IdentityError("identity.did.methods: only 'key' is supported")

    # --- public entry point -------------------------------------------------

    def verify(
        self,
        principal: Principal,
        *,
        request_digest: Optional[str] = None,
        pep_can_attest_x509: bool = False,
        now: Optional[datetime] = None,
        async_max_age_s: Optional[int] = None,
    ) -> VerifiedIdentity:
        """``async_max_age_s`` admits a longer-lived proof for store-and-forward
        surfaces (email), only if the proof is a signed intent with a ``jti``;
        the caller must then check the intent and claim the ``jti``."""
        now = now or datetime.now(timezone.utc)
        ident = principal.identity
        if ident.scheme == "spiffe":
            return self._spiffe(ident, now, pep_can_attest_x509)
        if ident.scheme == "did":
            return self._did(ident, principal, request_digest, now, async_max_age_s)
        if ident.scheme == "agent-card":
            return self._card(ident, principal, request_digest, now, async_max_age_s)
        raise IdentityError("unsupported identity scheme")

    # --- schemes ------------------------------------------------------------

    def _spiffe(self, ident: Identity, now: datetime, can_attest: bool) -> VerifiedIdentity:
        m = _SPIFFE_RE.match(ident.subject)
        if not m:
            raise IdentityError("subject is not a SPIFFE ID")
        td = self.trust_domains.get(m.group(1))
        if td is None:
            raise IdentityError("SPIFFE trust domain is not trusted")
        if ident.proof.startswith("-----BEGIN CERTIFICATE-----"):
            if not can_attest:
                raise IdentityError("X.509-SVID accepted only from a PEP that attests mTLS")
            spiffe_id = _verify_x509_svid(ident.proof.encode(), td, now)
        else:
            if not td.jwt_keys:
                raise IdentityError("trust domain has no JWT bundle")
            try:
                _, claims = jws_verify(ident.proof, td.jwt_keys)
            except CryptoError as exc:
                raise IdentityError(f"JWT-SVID: {exc}") from exc
            aud = claims.get("aud")
            auds = aud if isinstance(aud, list) else [aud]
            if self.audience not in auds:
                raise IdentityError("JWT-SVID audience mismatch")
            exp = claims.get("exp")
            if not isinstance(exp, (int, float)) or now.timestamp() >= exp:
                raise IdentityError("JWT-SVID expired or has no exp")
            spiffe_id = claims.get("sub")
        if spiffe_id != ident.subject:
            raise IdentityError("SVID subject does not match the presented SPIFFE ID")
        return VerifiedIdentity("spiffe", spiffe_id, frozenset({spiffe_id}))

    def _check_pop(self, token: str, did: str, principal: Principal, request_digest: Optional[str], now: datetime, async_max_age_s: Optional[int] = None) -> dict:
        try:
            pub = public_from_did_key(did)
        except CryptoError as exc:
            raise IdentityError(f"invalid did:key: {exc}") from exc
        try:
            header, claims = jws_verify(token, {"agent": pub})
        except CryptoError as exc:
            raise IdentityError(f"proof: {exc}") from exc
        if header.get("alg") != "EdDSA":
            raise IdentityError("proof must be EdDSA")
        if claims.get("iss") != did or claims.get("sub") != did:
            raise IdentityError("proof iss/sub must be the agent's did:key")
        aud = claims.get("aud")
        if aud != self.audience and not (isinstance(aud, list) and self.audience in aud):
            raise IdentityError("proof audience mismatch")
        iat, exp = claims.get("iat"), claims.get("exp")
        if not isinstance(iat, int) or not isinstance(exp, int):
            raise IdentityError("proof needs integer iat and exp")
        t = int(now.timestamp())
        if iat > t + CLOCK_SKEW_S:
            raise IdentityError("proof issued in the future")
        if t >= exp:
            raise IdentityError("proof expired")
        limit = self.max_age_s
        mail_borne = "msg" in claims or "intent" in claims
        if mail_borne:
            # Tokens carried in mail are seen by every relay. One is a proof
            # only as a signed intent on the email surface, where the PDP
            # re-derives the action from it and spends its jti once; a seal
            # (no intent) is never a proof.
            if not (async_max_age_s and isinstance(claims.get("intent"), dict) and "jti" in claims):
                raise IdentityError("a mail-borne token is a proof only as a signed intent on the email surface")
            limit = max(limit, async_max_age_s)
        if exp - iat > limit:
            raise IdentityError("proof lifetime exceeds identity.proof_max_age_s")
        if claims.get("agent_instance") != principal.agent_instance:
            raise IdentityError("proof is for a different agent_instance")
        if "request_digest" in claims and claims["request_digest"] != request_digest:
            raise IdentityError("proof is bound to a different request")
        return claims

    def _did(self, ident: Identity, principal: Principal, request_digest: Optional[str], now: datetime, async_max_age_s: Optional[int] = None) -> VerifiedIdentity:
        if not ident.subject.startswith("did:key:"):
            raise IdentityError("only did:key is supported")
        claims = self._check_pop(ident.proof, ident.subject, principal, request_digest, now, async_max_age_s)
        return VerifiedIdentity("did", ident.subject, frozenset({ident.subject}), claims=claims)

    def _card(self, ident: Identity, principal: Principal, request_digest: Optional[str], now: datetime, async_max_age_s: Optional[int] = None) -> VerifiedIdentity:
        if ident.card is None:
            raise IdentityError("agent-card identity requires identity.card")
        try:
            card = verify_card(ident.card, self.card_issuers, now)
        except CardError as exc:
            raise IdentityError(f"agent card: {exc}") from exc
        if card["agent_key"] != ident.subject:
            raise IdentityError("identity.subject must be the card's agent_key")
        claims = self._check_pop(ident.proof, card["agent_key"], principal, request_digest, now, async_max_age_s)
        return VerifiedIdentity(
            "agent-card",
            ident.subject,
            frozenset({f"card-issuer:{card['issuer']}", ident.subject}),
            attested_class=card["agent_class"],
            attested_version=card.get("agent_version"),
            issuer=card["issuer"],
            claims=claims,
        )


def _resolve(path: str, base_dir: Optional[Path]) -> Path:
    p = Path(path)
    if not p.is_absolute() and base_dir is not None:
        p = base_dir / p
    return p


def _verify_x509_svid(pem: bytes, td: TrustDomain, now: datetime) -> str:
    """Validate an X.509-SVID chain (leaf first) per the SPIFFE X509-SVID spec."""
    if not td.x509_roots:
        raise IdentityError("trust domain has no X.509 bundle")
    try:
        chain = x509.load_pem_x509_certificates(pem)
    except ValueError as exc:
        raise IdentityError("X.509-SVID is not a PEM certificate chain") from exc
    if not chain or len(chain) > 8:
        raise IdentityError("X.509-SVID chain length out of bounds")
    leaf = chain[0]
    try:
        san = leaf.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value
    except x509.ExtensionNotFound as exc:
        raise IdentityError("X.509-SVID has no URI SAN") from exc
    uris = san.get_values_for_type(x509.UniformResourceIdentifier)
    if len(uris) != 1 or not _SPIFFE_RE.match(uris[0]) or _SPIFFE_RE.match(uris[0]).group(1) != td.name:
        raise IdentityError("X.509-SVID must carry exactly one SPIFFE ID in this trust domain")
    if _is_ca(leaf):
        raise IdentityError("X.509-SVID leaf must not be a CA")
    try:
        ku = leaf.extensions.get_extension_for_oid(ExtensionOID.KEY_USAGE).value
        if not ku.digital_signature or ku.key_cert_sign or ku.crl_sign:
            raise IdentityError("X.509-SVID leaf key usage is wrong")
    except x509.ExtensionNotFound as exc:
        raise IdentityError("X.509-SVID leaf has no key usage") from exc
    for cert in chain:
        if not (cert.not_valid_before_utc <= now < cert.not_valid_after_utc):
            raise IdentityError("certificate in X.509-SVID chain is not currently valid")
    for child, parent in zip(chain, chain[1:]):
        if not _is_ca(parent):
            raise IdentityError("intermediate is not a CA")
        try:
            child.verify_directly_issued_by(parent)
        except Exception as exc:  # noqa: BLE001 - InvalidSignature, ValueError, TypeError
            raise IdentityError("X.509-SVID chain does not verify") from exc
    top = chain[-1]
    for root in td.x509_roots:
        if not (root.not_valid_before_utc <= now < root.not_valid_after_utc):
            continue
        try:
            top.verify_directly_issued_by(root)
            return uris[0]
        except Exception:  # noqa: BLE001 - try the next root
            continue
    raise IdentityError("X.509-SVID does not chain to the trust bundle")


def _is_ca(cert: x509.Certificate) -> bool:
    try:
        return bool(cert.extensions.get_extension_for_oid(ExtensionOID.BASIC_CONSTRAINTS).value.ca)
    except x509.ExtensionNotFound:
        return False
