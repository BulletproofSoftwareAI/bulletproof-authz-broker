"""Shared test helpers: agents with did:key identities, policies, requests."""

from __future__ import annotations

import hashlib
import time
from pathlib import Path
from typing import Any, Optional

import yaml

from aab.crypto import SigningKey, jws_sign_eddsa
from aab.engine import ControlPlane, PepCaller
from aab.broker import CredentialBroker
from aab.ledger import Ledger
from aab.models import DecideRequest

VERSION = "sha256:" + hashlib.sha256(b"agent definition v1").hexdigest()
PEP = PepCaller("test-pep", frozenset({"pep"}))


class Agent:
    """An agent holding a did:key; it signs proofs, never sees credentials."""

    def __init__(self, agent_class: str, instance: Optional[str] = None, version: str = VERSION):
        self.key = SigningKey.generate()
        self.agent_class = agent_class
        self.instance = instance or f"nhi_{agent_class}_{self.key.kid[:8]}"
        self.version = version

    @property
    def did(self) -> str:
        return self.key.did

    def proof(self, aud: str = "aab", lifetime: int = 120, at: Optional[float] = None, **extra: Any) -> str:
        now = int(at if at is not None else time.time())
        claims = {"iss": self.did, "sub": self.did, "aud": aud, "iat": now, "exp": now + lifetime, "agent_instance": self.instance}
        claims.update(extra)
        return jws_sign_eddsa(self.key, claims)

    def principal(self, **proof_kw: Any) -> dict:
        return {
            "agent_class": self.agent_class,
            "agent_version": self.version,
            "agent_instance": self.instance,
            "identity": {"scheme": "did", "subject": self.did, "proof": self.proof(**proof_kw)},
        }

    def request(
        self,
        capability: str = "db.read",
        verb: str = "get",
        resource: str = "orders/1",
        classification: str = "internal",
        reach: Optional[str] = "internal",
        chain: Optional[list] = None,
        surface: str = "a2a",
        mode: Optional[str] = None,
        at: Optional[float] = None,
        **context: Any,
    ) -> DecideRequest:
        ctx = {"reach": reach, **context}
        body = {
            "principal": self.principal(at=at),
            "delegation_chain": chain or [],
            "action": {"capability": capability, "verb": verb},
            "resource": {"id": resource, "classification": classification},
            "context": ctx,
            "surface": surface,
        }
        if mode:
            body["mode"] = mode
        return DecideRequest.model_validate(body)


def base_policy(*agents: Agent, mode: str = "enforce", grant: Optional[dict] = None, **top: Any) -> dict:
    default_grant = {
        "capabilities": {"db.read": ["get", "list"], "db.write": ["update"], "a2a.invoke": ["*"]},
        "ceiling": "confidential",
        "reach": ["internal", "web:*.example.com"],
    }
    doc = {"policy_version": "test.1", "agents": {}}
    for a in agents:
        doc["agents"].setdefault(a.agent_class, {"mode": mode, "identities": [], "grant": grant if grant is not None else default_grant})
        doc["agents"][a.agent_class]["identities"].append(a.did)
    doc.update(top)
    return doc


def make_plane(tmp_path: Path, doc: dict, *, allow_dev: bool = True, clock=None) -> ControlPlane:
    pol = tmp_path / "policy.yaml"
    pol.write_text(yaml.safe_dump(doc, sort_keys=False))
    key_path = tmp_path / "node.pem"
    key = SigningKey.load(key_path) if key_path.exists() else SigningKey.generate()
    if not key_path.exists():
        key.save(key_path)
    ledger = Ledger(tmp_path / "ledger.db", key, synchronous="NORMAL")
    kw = {"clock": clock} if clock else {}
    return ControlPlane(pol, ledger, key, CredentialBroker(allow_dev=allow_dev), **kw)
