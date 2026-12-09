"""F0.6 identity consumption: SPIFFE (JWT-SVID, X.509-SVID), DID, agent card. Issues none."""

import json
import time
from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.x509.oid import NameOID

from aab.cards import issue_card
from aab.crypto import SigningKey, b64u_encode
from aab.engine import PepCaller
from aab.models import DecideRequest
from helpers import PEP, VERSION, Agent, make_plane

TD = "example.org"
SPIFFE_ID = f"spiffe://{TD}/agent/research"


def _es256_jwt(priv, claims, kid="k1"):
    header = {"alg": "ES256", "kid": kid, "typ": "JWT"}
    h = b64u_encode(json.dumps(header).encode())
    p = b64u_encode(json.dumps(claims).encode())
    der = priv.sign(f"{h}.{p}".encode(), ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der)
    return f"{h}.{p}.{b64u_encode(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))}"


def _jwk(pub, kid="k1"):
    n = pub.public_numbers()
    return {"kty": "EC", "crv": "P-256", "kid": kid, "x": b64u_encode(n.x.to_bytes(32, "big")), "y": b64u_encode(n.y.to_bytes(32, "big"))}


def _req(identity, agent_class="research", instance="nhi_research_1"):
    return DecideRequest.model_validate({
        "principal": {"agent_class": agent_class, "agent_version": VERSION, "agent_instance": instance, "identity": identity},
        "action": {"capability": "db.read", "verb": "get"},
        "resource": {"id": "r", "classification": "internal"},
        "context": {"reach": "internal"},
        "surface": "a2a",
    })


GRANT = {"capabilities": {"db.read": ["get"]}, "ceiling": "internal", "reach": ["internal"]}


@pytest.fixture
def spiffe_plane(tmp_path):
    jwt_key = ec.generate_private_key(ec.SECP256R1())
    ca_key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(timezone.utc)
    ca = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "SPIRE")]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "SPIRE")]))
        .public_key(ca_key.public_key()).serial_number(1)
        .not_valid_before(now - timedelta(hours=1)).not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName([x509.UniformResourceIdentifier(f"spiffe://{TD}")]), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    (tmp_path / "bundle.pem").write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    (tmp_path / "jwks.json").write_text(json.dumps({"keys": [_jwk(jwt_key.public_key())]}))
    doc = {"policy_version": "t", "identity": {"audience": "aab", "spiffe": {"trust_domains": {TD: {"jwt_bundle": "jwks.json", "x509_bundle": "bundle.pem"}}}},
           "agents": {"research": {"mode": "enforce", "identities": [SPIFFE_ID], "grant": GRANT}}}
    plane = make_plane(tmp_path, doc)
    return plane, jwt_key, ca_key, ca


def _svid_cert(ca_key, ca, uri=SPIFFE_ID, is_ca=False):
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([])).issuer_name(ca.subject).public_key(key.public_key()).serial_number(7)
        .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(hours=1))
        .add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(True, False, False, False, False, is_ca, is_ca, False, False), critical=True)
        .add_extension(x509.SubjectAlternativeName([x509.UniformResourceIdentifier(uri)]), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def test_jwt_svid(spiffe_plane):
    plane, jwt_key, *_ = spiffe_plane
    now = int(time.time())
    tok = _es256_jwt(jwt_key, {"sub": SPIFFE_ID, "aud": ["aab"], "exp": now + 300, "iat": now})
    assert plane.decide(_req({"scheme": "spiffe", "subject": SPIFFE_ID, "proof": tok}), PEP)["decision"] == "allow"


@pytest.mark.parametrize("claims_patch", [{"aud": ["other"]}, {"exp": 1}, {"sub": f"spiffe://{TD}/agent/other"}])
def test_jwt_svid_rejections(spiffe_plane, claims_patch):
    plane, jwt_key, *_ = spiffe_plane
    now = int(time.time())
    claims = {"sub": SPIFFE_ID, "aud": ["aab"], "exp": now + 300}
    claims.update(claims_patch)
    r = plane.decide(_req({"scheme": "spiffe", "subject": SPIFFE_ID, "proof": _es256_jwt(jwt_key, claims)}), PEP)
    assert r["reason"] == "identity not verified"


def test_jwt_svid_signed_by_untrusted_key(spiffe_plane):
    plane, *_ = spiffe_plane
    rogue = ec.generate_private_key(ec.SECP256R1())
    tok = _es256_jwt(rogue, {"sub": SPIFFE_ID, "aud": "aab", "exp": int(time.time()) + 60})
    assert plane.decide(_req({"scheme": "spiffe", "subject": SPIFFE_ID, "proof": tok}), PEP)["reason"] == "identity not verified"


def test_jwt_alg_none_and_hmac_refused(spiffe_plane):
    plane, *_ = spiffe_plane
    for alg in ("none", "HS256"):
        h = b64u_encode(json.dumps({"alg": alg, "kid": "k1"}).encode())
        p = b64u_encode(json.dumps({"sub": SPIFFE_ID, "aud": "aab", "exp": int(time.time()) + 60}).encode())
        r = plane.decide(_req({"scheme": "spiffe", "subject": SPIFFE_ID, "proof": f"{h}.{p}.AAAA"}), PEP)
        assert r["reason"] == "identity not verified"


def test_x509_svid_requires_attesting_pep(spiffe_plane):
    plane, _, ca_key, ca = spiffe_plane
    ident = {"scheme": "spiffe", "subject": SPIFFE_ID, "proof": _svid_cert(ca_key, ca)}
    assert plane.decide(_req(ident), PEP)["reason"] == "identity not verified"
    attesting = PepCaller("mtls-gateway", frozenset({"pep", "attest_x509"}))
    assert plane.decide(_req(ident), attesting)["decision"] == "allow"


def test_x509_svid_rejections(spiffe_plane):
    plane, _, ca_key, ca = spiffe_plane
    attesting = PepCaller("mtls-gateway", frozenset({"pep", "attest_x509"}))
    rogue_key = ec.generate_private_key(ec.SECP256R1())
    for pem in (
        _svid_cert(rogue_key, ca),  # not signed by the bundle CA
        _svid_cert(ca_key, ca, uri="spiffe://other.org/agent/research"),
        _svid_cert(ca_key, ca, is_ca=True),
    ):
        r = plane.decide(_req({"scheme": "spiffe", "subject": SPIFFE_ID, "proof": pem}), attesting)
        assert r["reason"] == "identity not verified"


def test_untrusted_trust_domain(spiffe_plane):
    plane, jwt_key, *_ = spiffe_plane
    sid = "spiffe://evil.org/agent/research"
    tok = _es256_jwt(jwt_key, {"sub": sid, "aud": "aab", "exp": int(time.time()) + 60})
    assert plane.decide(_req({"scheme": "spiffe", "subject": sid, "proof": tok}), PEP)["reason"] == "identity not verified"


# --- agent cards ---------------------------------------------------------------

@pytest.fixture
def card_plane(tmp_path):
    issuer = SigningKey.generate()
    agent = Agent("research", instance="nhi_research_1")
    doc = {"policy_version": "t", "identity": {"agent_card": {"issuers": [issuer.did]}},
           "agents": {"research": {"mode": "enforce", "identities": [f"card-issuer:{issuer.did}"], "grant": GRANT}}}
    return make_plane(tmp_path, doc), issuer, agent


def test_agent_card(card_plane):
    plane, issuer, agent = card_plane
    card = issue_card(issuer, agent_class="research", agent_key=agent.did, agent_version=VERSION)
    r = plane.decide(_req({"scheme": "agent-card", "subject": agent.did, "proof": agent.proof(), "card": card}), PEP)
    assert r["decision"] == "allow"


def test_agent_card_rejections(card_plane):
    plane, issuer, agent = card_plane
    good = issue_card(issuer, agent_class="research", agent_key=agent.did)
    tampered = dict(good, agent_class="admin")
    rogue = issue_card(SigningKey.generate(), agent_class="research", agent_key=agent.did)
    expired = issue_card(issuer, agent_class="research", agent_key=agent.did, lifetime=timedelta(seconds=-1))
    for card in (tampered, rogue, expired, {k: v for k, v in good.items() if k != "signature"}):
        r = plane.decide(_req({"scheme": "agent-card", "subject": agent.did, "proof": agent.proof(), "card": card}), PEP)
        assert r["reason"] == "identity not verified", card
    # A valid card for another class: verified, but not bound.
    other = issue_card(issuer, agent_class="writer", agent_key=agent.did)
    r = plane.decide(_req({"scheme": "agent-card", "subject": agent.did, "proof": agent.proof(), "card": other}), PEP)
    assert r["reason"] == "identity not bound to agent class"
    # Card attests a version that is not the one presented.
    v2 = issue_card(issuer, agent_class="research", agent_key=agent.did, agent_version="sha256:" + "0" * 64)
    r = plane.decide(_req({"scheme": "agent-card", "subject": agent.did, "proof": agent.proof(), "card": v2}), PEP)
    assert r["reason"] == "identity not bound to agent class"

