"""Contract aab-principal-v1: the broker passes its own X-AAB-Principal vectors.

``contracts/aab-principal-v1/vectors.json`` is what every other implementation
of the header (signers and verifiers, in any language) tests against. These
tests prove three things about it:

1. it is current: regenerating it from this code gives the committed bytes,
   and SHA256SUMS names them;
2. the broker's verifier reaches every expected outcome, both directly
   (decode -> Principal -> IdentityVerifier) and end to end through
   ``ControlPlane.decide`` on the a2a surface, with the clock at ``now``;
3. every ``signer`` entry reproduces its proof byte for byte from the inputs
   in the file alone (Ed25519 is deterministic).
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
from datetime import datetime, timezone
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient
from cryptography.hazmat.primitives.asymmetric import ed25519

from aab.crypto import SigningKey, jws_sign_eddsa
from aab.engine import ControlPlane
from aab.identity import CLOCK_SKEW_S, IdentityError, IdentityVerifier
from aab.ledger import Ledger
from aab.server import create_app
from aab.auth import TokenEntry, TokenStore
from aab.broker import CredentialBroker
from aab.models import DecideRequest, Principal
from aab.pep.a2a import MAX_HEADER_BYTES, PRINCIPAL_HEADER, a2a_request, decode_header
from helpers import PEP

CONTRACT_DIR = Path(__file__).resolve().parent.parent / "contracts" / "aab-principal-v1"
VECTORS = json.loads((CONTRACT_DIR / "vectors.json").read_text(encoding="utf-8"))
BY_ID = {v["id"]: v for v in VECTORS["vectors"]}


def _generator():
    spec = importlib.util.spec_from_file_location("aab_principal_v1_generate", CONTRACT_DIR / "generate.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _key(name: str) -> SigningKey:
    return SigningKey(ed25519.Ed25519PrivateKey.from_private_bytes(bytes.fromhex(VECTORS["test_keys"][name]["seed_hex"])))


def _at(ts: int) -> datetime:
    return datetime.fromtimestamp(ts, timezone.utc)


# --- 1. the file is current ---------------------------------------------------------

def test_vectors_regenerate_byte_for_byte():
    data, sums = _generator().render()
    assert (CONTRACT_DIR / "vectors.json").read_bytes() == data, "vectors.json is stale: run contracts/aab-principal-v1/generate.py"
    assert (CONTRACT_DIR / "SHA256SUMS").read_bytes() == sums


def test_sha256sums_names_the_committed_file():
    want = hashlib.sha256((CONTRACT_DIR / "vectors.json").read_bytes()).hexdigest()
    assert (CONTRACT_DIR / "SHA256SUMS").read_text() == f"{want}  vectors.json\n"


def test_header_metadata_matches_the_code():
    assert VECTORS["contract"] == "aab-principal-v1"
    assert VECTORS["header"] == PRINCIPAL_HEADER
    assert VECTORS["verifier"]["clock_skew_s"] == CLOCK_SKEW_S
    assert VECTORS["verifier"]["max_header_bytes"] == MAX_HEADER_BYTES
    for name, k in VECTORS["test_keys"].items():
        assert _key(name).did == k["did"]
        assert "TEST ONLY" in k["warning"]


def test_required_cases_are_covered():
    codes = {v["expect"].get("error") for v in VECTORS["vectors"]}
    assert {"expired", "not_yet_valid", "bad_signature", "instance_mismatch", "request_mismatch", "missing_header", "malformed_header"} <= codes
    for vid in ("valid", "expired-at-exp", "skew-at-limit", "skew-past-limit", "wrong-key", "tampered-claims", "tampered-request-body", "missing-header"):
        assert vid in BY_ID
    # The skew pair straddles the boundary by exactly one second.
    assert BY_ID["skew-at-limit"]["expect"]["valid"] is True
    assert BY_ID["skew-past-limit"]["now"] == BY_ID["skew-at-limit"]["now"] - 1
    # So does the expiry pair.
    assert BY_ID["valid-last-second"]["expect"]["valid"] is True
    assert BY_ID["expired-at-exp"]["now"] == BY_ID["valid-last-second"]["now"] + 1
    assert len(BY_ID) == len(VECTORS["vectors"]), "vector ids must be unique"


# --- 2. the verifier reaches every outcome -----------------------------------------

def _verify(v: dict) -> dict:
    try:
        value = decode_header(v["header"])
    except ValueError:
        return {"valid": False, "error": "malformed_header"}
    if value is None:
        return {"valid": False, "error": "missing_header"}
    try:
        principal = Principal.model_validate(value)
    except ValueError:
        return {"valid": False, "error": "malformed_header"}
    cfg = {"audience": VECTORS["verifier"]["audience"], "proof_max_age_s": VECTORS["verifier"]["proof_max_age_s"]}
    try:
        IdentityVerifier(cfg).verify(principal, request_digest=v["request_digest"], now=_at(v["now"]))
    except IdentityError as exc:
        return {"valid": False, "detail": str(exc)}
    return {"valid": True}


@pytest.mark.parametrize("vector", VECTORS["vectors"], ids=lambda v: v["id"])
def test_identity_verifier_passes_vector(vector):
    got = _verify(vector)
    want = vector["expect"]
    assert got["valid"] is want["valid"]
    if want["valid"]:
        return
    if want["error"] in ("missing_header", "malformed_header"):
        assert got["error"] == want["error"]
    else:
        assert got["detail"] == want["broker_detail"]


def _plane(tmp_path: Path, now: int) -> ControlPlane:
    doc = {
        "policy_version": "contract.1",
        "agents": {
            VECTORS["vectors"][0]["principal"]["agent_class"]: {
                "mode": "enforce",
                "identities": [VECTORS["test_keys"]["agent"]["did"]],
                "grant": {"capabilities": {"a2a.invoke": ["invoke"]}, "ceiling": "internal", "reach": ["internal"]},
            }
        },
    }
    pol = tmp_path / "policy.yaml"
    pol.write_text(yaml.safe_dump(doc, sort_keys=False))
    key = SigningKey.generate()
    ledger = Ledger(tmp_path / "ledger.db", key, synchronous="NORMAL")
    return ControlPlane(pol, ledger, key, CredentialBroker(allow_dev=True), clock=lambda: _at(now))


DECIDABLE = [v for v in VECTORS["vectors"] if v["principal"] is not None and v["expect"].get("error") != "malformed_header"]


@pytest.mark.parametrize("vector", DECIDABLE, ids=lambda v: v["id"])
def test_decide_end_to_end_passes_vector(vector, tmp_path):
    """The real PDP path: the a2a request the gateway builds, decided at ``now``.

    For request-bound vectors this also proves the vector's ``request_digest``
    is the digest the engine itself computes for ``request``.
    """
    plane = _plane(tmp_path, vector["now"])
    req = DecideRequest.model_validate(a2a_request(decode_header(vector["header"]), vector["request"]["target_agent_id"]))
    decision = plane.decide(req, PEP)
    if vector["expect"]["valid"]:
        assert decision["decision"] == "allow", decision
        return
    assert decision["decision"] == "deny"
    assert decision["reason"] == "identity not verified"
    record = list(plane.ledger.iter_kind("decision"))[-1]
    assert record["detail"] == vector["expect"]["broker_detail"]


@pytest.mark.parametrize("vid", ["alg-list", "kid-list"])
def test_unhashable_header_fields_are_a_deny_not_a_500(vid, tmp_path):
    """Regression: a list-valued alg or kid in the proof header raised TypeError
    out of jws_verify, so /v1/decide answered 500 and a gateway recorded an
    outage. It is a malformed identity: 200 with a signed deny."""
    v = BY_ID[vid]
    plane = _plane(tmp_path, v["now"])
    tokens = TokenStore([TokenEntry("gateway", hashlib.sha256(b"pep").digest(), frozenset({"pep"}))])
    client = TestClient(create_app(plane, tokens), raise_server_exceptions=False)
    body = a2a_request(decode_header(v["header"]), v["request"]["target_agent_id"])
    r = client.post("/v1/decide", json=body, headers={"Authorization": "Bearer pep"})
    assert r.status_code == 200, r.text
    assert r.json()["decision"] == "deny" and r.json()["reason"] == "identity not verified"


def test_malformed_and_missing_headers_never_reach_decide():
    for vid in ("missing-header", "not-json", "not-a-principal"):
        v = BY_ID[vid]
        if v["header"] is None:
            assert decode_header(v["header"]) is None
            continue
        with pytest.raises(ValueError):
            DecideRequest.model_validate(a2a_request(decode_header(v["header"]), "t"))


# --- 3. signers reproduce the proofs ------------------------------------------------

SIGNED = [v for v in VECTORS["vectors"] if "signer" in v]


@pytest.mark.parametrize("vector", SIGNED, ids=lambda v: v["id"])
def test_signer_inputs_reproduce_proof(vector):
    s = vector["signer"]
    key = _key(s["key"])
    claims = {
        "iss": key.did,
        "sub": key.did,
        "aud": s["audience"],
        "iat": s["iat"],
        "exp": s["iat"] + s["ttl_s"],
        "agent_instance": s["agent_instance"],
    }
    if "request_digest" in s:
        claims["request_digest"] = s["request_digest"]
    principal = decode_header(vector["header"])
    assert principal == vector["principal"]
    assert principal == {
        "agent_class": s["agent_class"],
        "agent_version": s["agent_version"],
        "agent_instance": s["agent_instance"],
        "identity": {"scheme": "did", "subject": key.did, "proof": jws_sign_eddsa(key, claims)},
    }
