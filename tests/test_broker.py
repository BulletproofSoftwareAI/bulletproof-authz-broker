"""F0.4 credential brokering: short-lived, injected at the boundary, never agent-visible."""

import json

import httpx
import pytest

from aab.broker import BrokerError, CredentialBroker, VaultBackend
from aab.engine import PepCaller
from helpers import PEP, Agent, base_policy, make_plane


@pytest.fixture
def setup(tmp_path):
    a = Agent("writer")
    doc = base_policy(a)
    doc["agents"]["writer"]["credentials"] = {"db.write": {"ref": "dev://db-writer", "ttl_s": 120}}
    plane = make_plane(tmp_path, doc)
    return plane, a


def test_allow_carries_obligation_not_secret(setup):
    plane, a = setup
    r = plane.decide(a.request(capability="db.write", verb="update"), PEP)
    assert r["decision"] == "allow"
    (ob,) = r["obligations"]
    assert ob["type"] == "inject_credential" and ob["ref"] == "dev://db-writer" and ob["ttl_s"] == 120
    assert set(ob) == {"type", "ref", "ttl_s", "credential_id", "inject"}


def test_redeem_once_by_the_deciding_pep_only(setup):
    plane, a = setup
    r = plane.decide(a.request(capability="db.write", verb="update"), PEP)
    cid = r["obligations"][0]["credential_id"]
    with pytest.raises(BrokerError):
        plane.broker.redeem(cid, r["decision_id"], "some-other-pep")
    pending, cred = plane.broker.redeem(cid, r["decision_id"], PEP.name)
    secret = cred.material["token"]
    assert secret.startswith("dev_")
    with pytest.raises(BrokerError):
        plane.broker.redeem(cid, r["decision_id"], PEP.name)
    # The secret is in no ledger record and in no response.
    dump = json.dumps(list(plane.ledger.iter_all()))
    assert secret not in dump
    assert secret not in json.dumps(r)
    assert "IssuedCredential(" in repr(cred) and secret not in repr(cred)


def test_no_obligation_on_deny(setup):
    plane, a = setup
    r = plane.decide(a.request(capability="db.write", verb="update", classification="restricted"), PEP)
    assert r["decision"] == "deny" and r["obligations"] == []


def test_dev_refs_refused_unless_enabled(tmp_path):
    a = Agent("writer")
    doc = base_policy(a)
    doc["agents"]["writer"]["credentials"] = {"db.write": {"ref": "dev://x"}}
    with pytest.raises(ValueError, match="dev credentials are disabled"):
        make_plane(tmp_path, doc, allow_dev=False)


def test_vault_backend_reads_dynamic_secret(monkeypatch):
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["url"] = str(request.url)
        seen["token"] = request.headers.get("x-vault-token")
        return httpx.Response(200, json={"lease_id": "database/creds/w/abc", "lease_duration": 3600,
                                         "data": {"username": "v-w-1", "password": "s3cret"}})

    vb = VaultBackend("https://vault.example", "broker-token")
    vb._client = httpx.Client(transport=httpx.MockTransport(handler))
    cred = vb.issue("database/creds/w", 300, post=False)
    assert seen == {"url": "https://vault.example/v1/database/creds/w", "token": "broker-token"}
    assert cred.material["password"] == "s3cret"
    assert cred.lease_id
    # TTL bounded by the policy even if Vault grants longer.
    import time

    assert cred.expires_at <= time.time() + 301


def test_vault_backend_requires_https():
    with pytest.raises(BrokerError):
        VaultBackend("http://vault.example", "t")


def test_vault_errors_do_not_leak(monkeypatch):
    vb = VaultBackend("https://vault.example", "broker-token")
    vb._client = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(403, text="permission denied for token broker-token")))
    with pytest.raises(BrokerError) as ei:
        vb.issue("x", 10, post=True)
    assert "broker-token" not in str(ei.value)
