"""Signing, verification and key encodings.

* Ed25519 for everything AAB itself signs (decisions, ledger records, agent
  cards, outbound mail, federation artefacts). Signatures are written
  ``ed25519:<base64url, no padding>``.
* ``did:key`` (multicodec ``0xed01`` + base58btc) names an Ed25519 public key;
  a node's id is the did:key of its signing key.
* Compact JWS verification for identity proofs: EdDSA, ES256, ES384, RS256,
  PS256 against JWKs. No ``alg: none``, no HMAC: a verifier must never accept
  a token signed with a key the presenter could know.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from .canonical import canonical_bytes

SIG_PREFIX = "ed25519:"


class CryptoError(ValueError):
    """A key, signature or token that failed to parse or verify."""


# --- base64url / base58 -----------------------------------------------------

def b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64u_decode(text: str) -> bytes:
    if not isinstance(text, str) or not text or len(text) > 1_000_000:
        raise CryptoError("invalid base64url")
    if any(c not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_" for c in text):
        raise CryptoError("invalid base64url")
    try:
        return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except Exception as exc:  # noqa: BLE001
        raise CryptoError("invalid base64url") from exc


_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def b58_encode(data: bytes) -> str:
    n = int.from_bytes(data, "big")
    out = []
    while n:
        n, r = divmod(n, 58)
        out.append(_B58[r])
    pad = len(data) - len(data.lstrip(b"\0"))
    return "1" * pad + "".join(reversed(out))


def b58_decode(text: str) -> bytes:
    if not text or len(text) > 256:
        raise CryptoError("invalid base58")
    n = 0
    for ch in text:
        idx = _B58.find(ch)
        if idx < 0:
            raise CryptoError("invalid base58")
        n = n * 58 + idx
    body = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    pad = len(text) - len(text.lstrip("1"))
    return b"\0" * pad + body


# --- Ed25519 keys -----------------------------------------------------------

_ED25519_MULTICODEC = b"\xed\x01"


def raw_public(pub: ed25519.Ed25519PublicKey) -> bytes:
    return pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def did_key(pub: ed25519.Ed25519PublicKey) -> str:
    """The ``did:key`` identifier of an Ed25519 public key."""
    return "did:key:z" + b58_encode(_ED25519_MULTICODEC + raw_public(pub))


def public_from_did_key(did: str) -> ed25519.Ed25519PublicKey:
    """Parse a ``did:key`` naming an Ed25519 key. Anything else is rejected."""
    if not isinstance(did, str) or not did.startswith("did:key:z"):
        raise CryptoError("not a base58btc did:key")
    raw = b58_decode(did[len("did:key:z"):])
    if len(raw) != 34 or raw[:2] != _ED25519_MULTICODEC:
        raise CryptoError("did:key is not an Ed25519 key")
    return ed25519.Ed25519PublicKey.from_public_bytes(raw[2:])


def public_from_b64u(text: str) -> ed25519.Ed25519PublicKey:
    raw = b64u_decode(text)
    if len(raw) != 32:
        raise CryptoError("Ed25519 public key must be 32 bytes")
    return ed25519.Ed25519PublicKey.from_public_bytes(raw)


def key_id(pub: ed25519.Ed25519PublicKey) -> str:
    """Short stable identifier of a public key (first 16 hex of its SHA-256)."""
    return hashlib.sha256(raw_public(pub)).hexdigest()[:16]


@dataclass(frozen=True)
class SigningKey:
    """An Ed25519 private key with its derived identifiers."""

    private: ed25519.Ed25519PrivateKey

    @property
    def public(self) -> ed25519.Ed25519PublicKey:
        return self.private.public_key()

    @property
    def kid(self) -> str:
        return key_id(self.public)

    @property
    def did(self) -> str:
        return did_key(self.public)

    @property
    def public_b64u(self) -> str:
        return b64u_encode(raw_public(self.public))

    @classmethod
    def generate(cls) -> "SigningKey":
        return cls(ed25519.Ed25519PrivateKey.generate())

    @classmethod
    def from_pem(cls, data: bytes) -> "SigningKey":
        key = serialization.load_pem_private_key(data, password=None)
        if not isinstance(key, ed25519.Ed25519PrivateKey):
            raise CryptoError("signing key must be Ed25519")
        return cls(key)

    @classmethod
    def load(cls, path: str | os.PathLike) -> "SigningKey":
        return cls.from_pem(Path(path).read_bytes())

    def to_pem(self) -> bytes:
        return self.private.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )

    def save(self, path: str | os.PathLike) -> None:
        """Write the PEM with owner-only permissions; never overwrite."""
        fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(self.to_pem())

    def sign_bytes(self, data: bytes) -> str:
        return SIG_PREFIX + b64u_encode(self.private.sign(data))

    def sign(self, value: Any) -> str:
        """Sign the canonical encoding of ``value``."""
        return self.sign_bytes(canonical_bytes(value))


def verify_bytes(pub: ed25519.Ed25519PublicKey, data: bytes, signature: str) -> bool:
    if not isinstance(signature, str) or not signature.startswith(SIG_PREFIX):
        return False
    try:
        sig = b64u_decode(signature[len(SIG_PREFIX):])
    except CryptoError:
        return False
    if len(sig) != 64:
        return False
    try:
        pub.verify(sig, data)
        return True
    except InvalidSignature:
        return False


def verify(pub: ed25519.Ed25519PublicKey, value: Any, signature: str) -> bool:
    """True if ``signature`` is a valid Ed25519 signature over canonical ``value``."""
    try:
        data = canonical_bytes(value)
    except ValueError:
        return False
    return verify_bytes(pub, data, signature)


# --- JWK / JWS --------------------------------------------------------------

_ALLOWED_JWS_ALGS = {"EdDSA", "ES256", "ES384", "RS256", "PS256"}


def jwk_to_public(jwk: dict) -> Any:
    """Parse a public JWK (OKP Ed25519, EC P-256/P-384, RSA >= 2048 bits)."""
    if not isinstance(jwk, dict):
        raise CryptoError("JWK must be an object")
    if any(k in jwk for k in ("d", "p", "q", "dp", "dq", "qi", "k")):
        raise CryptoError("JWK carries private or symmetric material")
    kty = jwk.get("kty")
    if kty == "OKP" and jwk.get("crv") == "Ed25519":
        return public_from_b64u(jwk.get("x", ""))
    if kty == "EC":
        curve = {"P-256": ec.SECP256R1(), "P-384": ec.SECP384R1()}.get(jwk.get("crv"))
        if curve is None:
            raise CryptoError("unsupported EC curve")
        x = int.from_bytes(b64u_decode(jwk.get("x", "")), "big")
        y = int.from_bytes(b64u_decode(jwk.get("y", "")), "big")
        try:
            return ec.EllipticCurvePublicNumbers(x, y, curve).public_key()
        except ValueError as exc:
            raise CryptoError("invalid EC point") from exc
    if kty == "RSA":
        n = int.from_bytes(b64u_decode(jwk.get("n", "")), "big")
        e = int.from_bytes(b64u_decode(jwk.get("e", "")), "big")
        if n.bit_length() < 2048:
            raise CryptoError("RSA key shorter than 2048 bits")
        return rsa.RSAPublicNumbers(e, n).public_key()
    raise CryptoError("unsupported JWK type")


def _alg_matches_key(alg: str, key: Any) -> bool:
    if alg == "EdDSA":
        return isinstance(key, ed25519.Ed25519PublicKey)
    if alg == "ES256":
        return isinstance(key, ec.EllipticCurvePublicKey) and key.curve.name == "secp256r1"
    if alg == "ES384":
        return isinstance(key, ec.EllipticCurvePublicKey) and key.curve.name == "secp384r1"
    if alg in ("RS256", "PS256"):
        return isinstance(key, rsa.RSAPublicKey)
    return False


def _verify_jws_sig(alg: str, key: Any, signing_input: bytes, sig: bytes) -> bool:
    try:
        if alg == "EdDSA":
            key.verify(sig, signing_input)
        elif alg in ("ES256", "ES384"):
            size = 32 if alg == "ES256" else 48
            if len(sig) != 2 * size:
                return False
            r = int.from_bytes(sig[:size], "big")
            s = int.from_bytes(sig[size:], "big")
            h = hashes.SHA256() if alg == "ES256" else hashes.SHA384()
            key.verify(encode_dss_signature(r, s), signing_input, ec.ECDSA(h))
        elif alg == "RS256":
            key.verify(sig, signing_input, padding.PKCS1v15(), hashes.SHA256())
        elif alg == "PS256":
            key.verify(
                sig,
                signing_input,
                padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32),
                hashes.SHA256(),
            )
        else:
            return False
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def jws_decode_unverified(token: str) -> tuple[dict, dict, bytes, bytes]:
    """Split a compact JWS into (header, claims, signing_input, signature)."""
    if not isinstance(token, str) or token.count(".") != 2 or len(token) > 64_000:
        raise CryptoError("malformed compact JWS")
    h64, p64, s64 = token.split(".")
    try:
        header = json.loads(b64u_decode(h64))
        claims = json.loads(b64u_decode(p64))
    except (ValueError, CryptoError) as exc:
        raise CryptoError("malformed compact JWS") from exc
    if not isinstance(header, dict) or not isinstance(claims, dict):
        raise CryptoError("malformed compact JWS")
    return header, claims, f"{h64}.{p64}".encode("ascii"), b64u_decode(s64)


def jws_verify(token: str, keys: list[dict] | dict[str, Any]) -> tuple[dict, dict]:
    """Verify a compact JWS against candidate keys; return (header, claims).

    ``keys`` is a JWKS ``keys`` list, or a mapping ``kid -> public key``.
    The header's ``alg`` must be allowed AND match the selected key's type, so
    an attacker cannot pick an algorithm the key was never meant for.
    """
    header, claims, signing_input, sig = jws_decode_unverified(token)
    alg = header.get("alg")
    # The header is attacker-controlled JSON: a list or object here must be a
    # refusal, not an unhashable-type TypeError escaping the verifier.
    if not isinstance(alg, str) or alg not in _ALLOWED_JWS_ALGS:
        raise CryptoError("JWS algorithm not allowed")
    if header.get("crit"):
        raise CryptoError("JWS crit extensions are not supported")
    kid = header.get("kid")
    if kid is not None and not isinstance(kid, str):
        raise CryptoError("malformed compact JWS")
    candidates: list[Any] = []
    if isinstance(keys, dict):
        # A mapping is a caller-chosen key set (e.g. the one key a did:key
        # names); the header kid is only a hint there.
        candidates = [keys[kid]] if kid is not None and kid in keys else list(keys.values())
    else:
        for jwk in keys:
            if kid is not None and jwk.get("kid") != kid:
                continue
            try:
                candidates.append(jwk_to_public(jwk))
            except CryptoError:
                continue
    for key in candidates:
        if _alg_matches_key(alg, key) and _verify_jws_sig(alg, key, signing_input, sig):
            return header, claims
    raise CryptoError("JWS signature did not verify")


def jws_sign_eddsa(key: SigningKey, claims: dict, kid: str | None = None, typ: str = "JWT") -> str:
    """Produce a compact EdDSA JWS (used by agents/tests to build proofs)."""
    header: dict[str, Any] = {"alg": "EdDSA", "typ": typ}
    if kid is not None:
        header["kid"] = kid
    h64 = b64u_encode(json.dumps(header, separators=(",", ":"), sort_keys=True).encode())
    p64 = b64u_encode(json.dumps(claims, separators=(",", ":"), sort_keys=True).encode())
    sig = key.private.sign(f"{h64}.{p64}".encode("ascii"))
    return f"{h64}.{p64}.{b64u_encode(sig)}"
