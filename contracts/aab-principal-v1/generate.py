#!/usr/bin/env python3
"""Generate the aab-principal-v1 test vectors from the broker's own code.

Every header, proof and request digest in ``vectors.json`` is produced here by
``aab.crypto`` / ``aab.pep.a2a`` / ``aab.canonical`` / ``aab.models``, and every
expected outcome is the one ``aab.identity.IdentityVerifier`` returns. Ed25519
is deterministic and all inputs are fixed, so the output is byte-for-byte
reproducible; ``tests/test_contract_aab_principal_v1.py`` regenerates it and
fails if the committed file drifts from the code.

    python contracts/aab-principal-v1/generate.py           # rewrite vectors.json and SHA256SUMS
    python contracts/aab-principal-v1/generate.py --check   # exit 1 if either is stale

TEST KEYS ONLY. The two Ed25519 seeds below are public, published in this
repository and in vectors.json. Anything they sign proves nothing. Never put
either seed, or a key derived from it, in a policy or a deployment.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from cryptography.hazmat.primitives.asymmetric import ed25519  # noqa: E402

from aab.canonical import digest, without  # noqa: E402
from aab.crypto import SigningKey, b64u_encode, jws_sign_eddsa  # noqa: E402
from aab.identity import CLOCK_SKEW_S, IdentityError, IdentityVerifier  # noqa: E402
from aab.models import DecideRequest, Principal, request_digest_body  # noqa: E402
from aab.pep.a2a import MAX_HEADER_BYTES, PRINCIPAL_HEADER, a2a_request, decode_header, encode_header  # noqa: E402

CONTRACT = "aab-principal-v1"
VECTORS_PATH = HERE / "vectors.json"
SUMS_PATH = HERE / "SHA256SUMS"

# --- fixed, PUBLIC, test-only inputs -----------------------------------------

TEST_KEY_WARNING = "TEST ONLY. Public seed published with these vectors; anything it signs proves nothing. Never use in a policy or deployment."
SEEDS = {
    # Bytes 0x01..0x20. The same seed bulletproof-memory's original fixture used.
    "agent": bytes(range(1, 33)),
    # Bytes 0x21..0x40: a different key, for the wrong-key vectors.
    "other": bytes(range(33, 65)),
}

AUDIENCE = "aab"
PROOF_MAX_AGE_S = 300
VERIFIER_CFG = {"audience": AUDIENCE, "proof_max_age_s": PROOF_MAX_AGE_S}

T0 = 1_765_300_000  # 2025-12-09T17:06:40Z: the proof's iat in every timed vector
TTL = 120
AGENT_CLASS = "vector-agent"
AGENT_INSTANCE = "nhi_vector_1"
AGENT_VERSION = "sha256:" + hashlib.sha256(b"aab-principal-v1 test agent definition").hexdigest()
TARGET = "vector-target"


def test_key(name: str) -> SigningKey:
    return SigningKey(ed25519.Ed25519PrivateKey.from_private_bytes(SEEDS[name]))


# --- building blocks (all broker code) -----------------------------------------

def claims_for(did: str, *, iat: int, ttl: int, audience: str = AUDIENCE, instance: str = AGENT_INSTANCE, **extra: Any) -> dict:
    claims = {"iss": did, "sub": did, "aud": audience, "iat": iat, "exp": iat + ttl, "agent_instance": instance}
    claims.update(extra)
    return claims


def principal_for(subject: str, proof: str, *, instance: str = AGENT_INSTANCE) -> dict:
    # Field order is the Principal model's; JSON key order is not part of the contract.
    return {
        "agent_class": AGENT_CLASS,
        "agent_version": AGENT_VERSION,
        "agent_instance": instance,
        "identity": {"scheme": "did", "subject": subject, "proof": proof},
    }


def bind_digest(principal: dict, target: str) -> str:
    """The digest a request-bound proof names: the whole decide request, minus the proof.

    Mirrors ``ControlPlane.decide`` (aab/engine.py); the broker test proves the
    engine agrees by running every request-bound vector through ``decide``.
    """
    req = DecideRequest.model_validate(a2a_request(principal, target))
    body = request_digest_body(req)
    proofless = dict(body)
    proofless["principal"] = dict(body["principal"])
    proofless["principal"]["identity"] = without(body["principal"]["identity"], "proof")
    return digest(proofless)


def verify(header: Optional[str], now: int, request_digest: Optional[str]) -> dict:
    """The outcome the broker's own code reaches for one header."""
    try:
        value = decode_header(header)
    except ValueError as exc:
        return {"valid": False, "error": "malformed_header", "broker_detail": f"undecodable header: {type(exc).__name__}"}
    if value is None:
        return {"valid": False, "error": "missing_header", "broker_detail": f"{PRINCIPAL_HEADER} header is required"}
    try:
        principal = Principal.model_validate(value)
    except ValueError:
        return {"valid": False, "error": "malformed_header", "broker_detail": "header is not a principal object"}
    try:
        IdentityVerifier(VERIFIER_CFG).verify(
            principal,
            request_digest=request_digest,
            now=datetime.fromtimestamp(now, timezone.utc),
        )
    except IdentityError as exc:
        return {"valid": False, "error": ERROR_CODES[str(exc)], "broker_detail": str(exc)}
    return {"valid": True}


# Stable, language-neutral codes for the broker's IdentityError messages.
# A message without a code here makes the generator fail, so a new rejection
# reason cannot reach the vectors without a code.
ERROR_CODES = {
    "proof: JWS signature did not verify": "bad_signature",
    "proof: JWS algorithm not allowed": "alg_not_allowed",
    "proof expired": "expired",
    "proof issued in the future": "not_yet_valid",
    "proof audience mismatch": "audience_mismatch",
    "proof lifetime exceeds identity.proof_max_age_s": "lifetime_exceeded",
    "proof is for a different agent_instance": "instance_mismatch",
    "proof is bound to a different request": "request_mismatch",
    "proof: invalid base64url": "malformed_proof",
    "proof: malformed compact JWS": "malformed_proof",
    "proof iss/sub must be the agent's did:key": "issuer_mismatch",
    "proof needs integer iat and exp": "malformed_claims",
    "proof: JWS crit extensions are not supported": "crit_unsupported",
}


def _tamper_payload(jws: str, **changes: Any) -> str:
    """Re-encode the JWS payload with ``changes`` and keep the old signature."""
    h, p, s = jws.split(".")
    claims = json.loads(_b64u_decode(p))
    claims.update(changes)
    return f"{h}.{b64u_encode(json.dumps(claims, separators=(',', ':'), sort_keys=True).encode())}.{s}"


def _flip_sig_byte(jws: str) -> str:
    h, p, s = jws.split(".")
    sig = bytearray(_b64u_decode(s))
    sig[0] ^= 0x01
    return f"{h}.{p}.{b64u_encode(bytes(sig))}"


def _alg_none(claims: dict, key: Optional[SigningKey] = None) -> str:
    """An ``alg: none`` JWS: empty signature, or (with ``key``) a real Ed25519 one."""
    header = b64u_encode(json.dumps({"alg": "none", "typ": "JWT"}, separators=(",", ":"), sort_keys=True).encode())
    payload = b64u_encode(json.dumps(claims, separators=(",", ":"), sort_keys=True).encode())
    sig = b64u_encode(key.private.sign(f"{header}.{payload}".encode("ascii"))) if key else ""
    return f"{header}.{payload}.{sig}"


def _with_header(claims: dict, header: dict, key: SigningKey) -> str:
    """A JWS with a chosen protected header, Ed25519-signed by ``key``."""
    h = b64u_encode(json.dumps(header, separators=(",", ":"), sort_keys=True).encode())
    p = b64u_encode(json.dumps(claims, separators=(",", ":"), sort_keys=True).encode())
    return f"{h}.{p}.{b64u_encode(key.private.sign(f'{h}.{p}'.encode('ascii')))}"


def _b64u_decode(text: str) -> bytes:
    import base64

    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


# --- the vectors ------------------------------------------------------------------

def build() -> dict:
    agent, other = test_key("agent"), test_key("other")

    def signed(key: SigningKey = agent, *, iat: int = T0, ttl: int = TTL, audience: str = AUDIENCE, **extra: Any) -> str:
        return jws_sign_eddsa(key, claims_for(agent.did, iat=iat, ttl=ttl, audience=audience, **extra))

    def signer(*, iat: int = T0, ttl: int = TTL, audience: str = AUDIENCE, request_digest: Optional[str] = None) -> dict:
        """Inputs from which an honest signer must reproduce this exact proof."""
        s = {
            "key": "agent",
            "agent_class": AGENT_CLASS,
            "agent_version": AGENT_VERSION,
            "agent_instance": AGENT_INSTANCE,
            "audience": audience,
            "iat": iat,
            "ttl_s": ttl,
        }
        if request_digest is not None:
            s["request_digest"] = request_digest
        return s

    good = principal_for(agent.did, signed())
    unbound_target = {"target_agent_id": TARGET}
    vectors: list[dict] = []

    def add(vid: str, description: str, header: Optional[str], now: int, *, sign: Optional[dict] = None, request_digest: Optional[str] = None, request: Optional[dict] = None) -> None:
        v: dict[str, Any] = {"id": vid, "description": description, "header": header, "now": now}
        v["principal"] = decode_header(header) if _decodes(header) else None
        v["request"] = request or unbound_target
        v["request_digest"] = request_digest
        if sign is not None:
            v["signer"] = sign
        v["expect"] = verify(header, now, request_digest)
        vectors.append(v)

    # Valid signatures.
    add("valid", "A fresh did:key proof, checked at its iat.", encode_header(good), T0, sign=signer())
    add("valid-last-second", "Checked one second before exp: still valid (exp is exclusive).", encode_header(good), T0 + TTL - 1, sign=signer())

    # Expiry.
    add("expired-at-exp", "Checked exactly at exp: expired (now >= exp).", encode_header(good), T0 + TTL, sign=signer())
    add("expired-long-ago", "Checked an hour after iat.", encode_header(good), T0 + 3600, sign=signer())

    # Clock skew at the boundary (iat may be up to CLOCK_SKEW_S in the verifier's future).
    add("skew-at-limit", f"Verifier clock {CLOCK_SKEW_S}s behind the signer: accepted (iat == now + skew).", encode_header(good), T0 - CLOCK_SKEW_S, sign=signer())
    add("skew-past-limit", f"Verifier clock {CLOCK_SKEW_S + 1}s behind the signer: issued in the future.", encode_header(good), T0 - CLOCK_SKEW_S - 1, sign=signer())

    # Wrong key.
    add("wrong-key", "Proof names the agent's did:key but is signed by a different key.", encode_header(principal_for(agent.did, signed(other))), T0)
    add(
        "wrong-subject",
        "Principal claims another did:key as its subject; the proof is signed by, and names, the agent's own key.",
        encode_header(principal_for(other.did, signed())),
        T0,
    )

    # Tampered claims, signature, or header body.
    add("tampered-claims", "Proof payload re-encoded with a later exp; original signature kept.", encode_header(principal_for(agent.did, _tamper_payload(signed(), exp=T0 + 3600))), T0)
    add("tampered-signature", "One bit of the proof signature flipped.", encode_header(principal_for(agent.did, _flip_sig_byte(signed()))), T0)
    add(
        "tampered-principal-instance",
        "Header body's agent_instance changed after signing; the proof names the original instance.",
        encode_header(principal_for(agent.did, signed(), instance="nhi_vector_2")),
        T0,
    )
    add("alg-none", "Unsigned proof (alg none, empty signature).", encode_header(principal_for(agent.did, _alg_none(claims_for(agent.did, iat=T0, ttl=TTL)))), T0)
    add(
        "alg-none-signed",
        "Proof whose header says alg none, carrying a valid Ed25519 signature by the agent's key.",
        encode_header(principal_for(agent.did, _alg_none(claims_for(agent.did, iat=T0, ttl=TTL), agent))),
        T0,
    )

    add(
        "alg-key-mismatch",
        "Header says ES256 (an allowed alg) but the key is Ed25519; signed by the agent's key.",
        encode_header(principal_for(agent.did, _with_header(claims_for(agent.did, iat=T0, ttl=TTL), {"alg": "ES256", "typ": "JWT"}, agent))),
        T0,
    )
    add(
        "crit-header",
        "EdDSA proof whose header lists a crit extension.",
        encode_header(principal_for(agent.did, _with_header(claims_for(agent.did, iat=T0, ttl=TTL), {"alg": "EdDSA", "crit": ["exp"], "typ": "JWT"}, agent))),
        T0,
    )
    add(
        "alg-list",
        "Header alg is a JSON list, not a string.",
        encode_header(principal_for(agent.did, _with_header(claims_for(agent.did, iat=T0, ttl=TTL), {"alg": ["EdDSA"], "typ": "JWT"}, agent))),
        T0,
    )
    add(
        "kid-list",
        "Header kid is a JSON list, not a string.",
        encode_header(principal_for(agent.did, _with_header(claims_for(agent.did, iat=T0, ttl=TTL), {"alg": "EdDSA", "kid": ["agent"], "typ": "JWT"}, agent))),
        T0,
    )
    add(
        "aud-list",
        "Proof aud is a list that contains the audience: accepted.",
        encode_header(principal_for(agent.did, signed(audience=["other-pdp", AUDIENCE]))),
        T0,
    )
    add(
        "crit-empty",
        "Header carries an empty crit list: accepted (only a non-empty crit is refused).",
        encode_header(principal_for(agent.did, _with_header(claims_for(agent.did, iat=T0, ttl=TTL), {"alg": "EdDSA", "crit": [], "typ": "JWT"}, agent))),
        T0,
    )
    add(
        "issuer-mismatch",
        "Proof signed by the agent's key, but its iss names a different did:key.",
        encode_header(principal_for(agent.did, jws_sign_eddsa(agent, dict(claims_for(agent.did, iat=T0, ttl=TTL), iss=other.did)))),
        T0,
    )
    add(
        "non-integer-iat",
        "Proof iat is a JSON string of digits, not an integer.",
        encode_header(principal_for(agent.did, jws_sign_eddsa(agent, {**claims_for(agent.did, iat=T0, ttl=TTL), "iat": "1765300000"}))),
        T0,
    )

    # Request binding (proof names a digest of the request it was made for).
    bound_proofless = principal_for(agent.did, "x")
    rd = bind_digest(bound_proofless, TARGET)
    rd_other = bind_digest(bound_proofless, "other-target")
    bound = encode_header(principal_for(agent.did, signed(request_digest=rd)))
    add("request-bound", "Proof bound to the request it arrives with.", bound, T0, sign=signer(request_digest=rd), request_digest=rd, request={"target_agent_id": TARGET})
    add(
        "tampered-request-body",
        "Same request-bound proof, replayed on a request to a different target agent.",
        bound,
        T0,
        sign=signer(request_digest=rd),
        request_digest=rd_other,
        request={"target_agent_id": "other-target"},
    )

    # Other claim checks.
    add("wrong-audience", "Proof addressed to a different PDP audience.", encode_header(principal_for(agent.did, signed(audience="not-aab"))), T0, sign=signer(audience="not-aab"))
    add(
        "lifetime-exceeded",
        f"Proof lifetime {PROOF_MAX_AGE_S + 1}s exceeds proof_max_age_s ({PROOF_MAX_AGE_S}).",
        encode_header(principal_for(agent.did, signed(ttl=PROOF_MAX_AGE_S + 1))),
        T0,
        sign=signer(ttl=PROOF_MAX_AGE_S + 1),
    )

    # Header presence and encoding.
    add("missing-header", f"No {PRINCIPAL_HEADER} header on the request.", None, T0)
    add("not-json", "Header is base64url, but not of JSON.", b64u_encode(b"not json"), T0)
    add("not-a-principal", "Header is base64url JSON, but not a principal object.", encode_header(["agent_class", AGENT_CLASS]), T0)

    return {
        "contract": CONTRACT,
        "header": PRINCIPAL_HEADER,
        "generator": "contracts/aab-principal-v1/generate.py",
        "test_keys": {
            name: {"seed_hex": seed.hex(), "did": test_key(name).did, "warning": TEST_KEY_WARNING}
            for name, seed in SEEDS.items()
        },
        "verifier": {
            "audience": AUDIENCE,
            "proof_max_age_s": PROOF_MAX_AGE_S,
            "clock_skew_s": CLOCK_SKEW_S,
            "max_header_bytes": MAX_HEADER_BYTES,
        },
        "error_codes": sorted(set(ERROR_CODES.values()) | {"missing_header", "malformed_header"}),
        "vectors": vectors,
    }


def _decodes(header: Optional[str]) -> bool:
    if header is None:
        return False
    try:
        return isinstance(decode_header(header), dict)
    except ValueError:
        return False


def render() -> tuple[bytes, bytes]:
    data = (json.dumps(build(), indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    sums = f"{hashlib.sha256(data).hexdigest()}  vectors.json\n".encode("ascii")
    return data, sums


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--check", action="store_true", help="exit 1 if vectors.json or SHA256SUMS is stale")
    args = ap.parse_args(argv)
    data, sums = render()
    if args.check:
        stale = [p.name for p, want in ((VECTORS_PATH, data), (SUMS_PATH, sums)) if not p.exists() or p.read_bytes() != want]
        if stale:
            print(f"stale: {', '.join(stale)}; run {Path(__file__).relative_to(ROOT)}", file=sys.stderr)
            return 1
        print(f"{CONTRACT}: vectors.json and SHA256SUMS are current")
        return 0
    VECTORS_PATH.write_bytes(data)
    SUMS_PATH.write_bytes(sums)
    print(f"wrote {VECTORS_PATH.relative_to(ROOT)} ({len(json.loads(data)['vectors'])} vectors), sha256 {sums.split()[0].decode()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
