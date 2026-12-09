"""End to end: the REAL bulletproof-a2a-gateway, patched, against a REAL PDP over HTTP.

Skipped unless ``AAB_GATEWAY_CHECKOUT`` points at a git checkout of
bulletproof-a2a-gateway that contains the patch's base commit. The test applies
``integrations/a2a-gateway/*.patch`` to a fresh copy, serves the PDP with
uvicorn on a loopback port, and drives the gateway in-process:

* an in-grant invoke runs, and the invoked agent receives its delegation chain;
* the child's own call, presented with that chain, is evaluated as the
  intersection with its caller (F0.3 across the adapter);
* an out-of-grant invoke is refused and never runs;
* every call is in the PDP's ledger and the chain verifies.
"""

from __future__ import annotations

import base64
import hashlib
import importlib
import json
import os
import shutil
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest
import uvicorn
import yaml

from aab.auth import TokenEntry, TokenStore
from aab.broker import CredentialBroker
from aab.crypto import SigningKey
from aab.engine import ControlPlane
from aab.ledger import Ledger
from aab.server import create_app
from helpers import Agent

CHECKOUT = os.environ.get("AAB_GATEWAY_CHECKOUT")
PATCH_DIR = Path(__file__).resolve().parents[2] / "integrations" / "a2a-gateway"
pytestmark = pytest.mark.skipif(not CHECKOUT, reason="set AAB_GATEWAY_CHECKOUT to a bulletproof-a2a-gateway checkout")


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="module")
def gateway_src(tmp_path_factory):
    dest = tmp_path_factory.mktemp("gw") / "bulletproof-a2a-gateway"
    base = (PATCH_DIR / "BASE_COMMIT").read_text().strip()
    subprocess.run(["git", "-C", CHECKOUT, "worktree", "add", "--detach", str(dest), base], check=True, capture_output=True)
    try:
        for patch in sorted(PATCH_DIR.glob("*.patch")):
            subprocess.run(["git", "-C", str(dest), "apply", "--index", str(patch)], check=True)
        yield dest
    finally:
        subprocess.run(["git", "-C", CHECKOUT, "worktree", "remove", "--force", str(dest)], capture_output=True)


@pytest.fixture(scope="module")
def pdp(tmp_path_factory):
    d = tmp_path_factory.mktemp("pdp")
    conductor, worker = Agent("conductor"), Agent("worker")
    policy = {
        "policy_version": "it.1",
        "agents": {
            "conductor": {"mode": "enforce", "identities": [conductor.did], "grant": {
                "capabilities": {"a2a.invoke": ["invoke"], "db.read": ["get"]}, "ceiling": "internal", "reach": ["internal"]}},
            "worker": {"mode": "enforce", "identities": [worker.did], "grant": {
                "capabilities": {"db.read": ["get"], "db.write": ["update"]}, "ceiling": "confidential", "reach": ["internal"]}},
        },
    }
    (d / "policy.yaml").write_text(yaml.safe_dump(policy))
    key = SigningKey.generate()
    plane = ControlPlane(d / "policy.yaml", Ledger(d / "ledger.db", key), key, CredentialBroker())
    tokens = TokenStore([TokenEntry("a2a-gateway", hashlib.sha256(b"gw-token").digest(), frozenset({"pep"}))])
    port = _free_port()
    server = uvicorn.Server(uvicorn.Config(create_app(plane, tokens), host="127.0.0.1", port=port, log_level="warning"))
    t = threading.Thread(target=server.run, daemon=True)
    t.start()
    for _ in range(100):
        if server.started:
            break
        time.sleep(0.05)
    yield plane, f"http://127.0.0.1:{port}", conductor, worker
    server.should_exit = True
    t.join(5)


def _b64(v) -> str:
    return base64.urlsafe_b64encode(json.dumps(v).encode()).rstrip(b"=").decode()


def test_gateway_enforces_through_real_pdp(gateway_src, pdp, monkeypatch):
    plane, url, conductor, worker = pdp
    registry = gateway_src / "it-registry.yaml"
    registry.write_text(yaml.safe_dump({"version": "1", "agents": [
        {"agent_id": "worker", "description": "w", "capabilities": ["work"], "trust_level": "standard"},
        {"agent_id": "vault-admin", "description": "v", "capabilities": ["admin"], "trust_level": "standard", "classification": "restricted"},
    ]}))
    env = {
        "A2A_REGISTRY_PATH": str(registry), "API_KEYS": "k", "A2A_INVOKER_EXECUTOR": "echo",
        "A2A_AUDIT_EVENT_ROUTER_URL": "http://127.0.0.1:1/events", "A2A_AUDIT_TIMEOUT_S": "0.05",
        "AAB_URL": url, "AAB_NODE_ID": plane.node_id, "AAB_PEP_TOKEN": "gw-token", "AAB_TIMEOUT_S": "5",
    }
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    monkeypatch.syspath_prepend(str(gateway_src))
    for m in [m for m in sys.modules if m == "src" or m.startswith("src.")]:
        monkeypatch.delitem(sys.modules, m)
    main = importlib.import_module("src.main")
    invoker = importlib.import_module("src.invoker")
    seen = []

    async def spy(agent_id, full_prompt, context, bare=None):
        seen.append({"agent_id": agent_id, "env": invoker.child_env()})
        return invoker.InvocationResult(success=True, output="done", return_code=0)

    monkeypatch.setitem(invoker.EXECUTORS, "echo", spy)
    from fastapi.testclient import TestClient

    client = TestClient(main.app)
    headers = {"X-API-Key": "k", "X-AAB-Principal": _b64(conductor.principal())}

    # 1. In grant: conductor may invoke the worker (internal).
    r = client.post("/api/v1/agents/worker/invoke", json={"prompt": "do it", "caller_id": "c"}, headers=headers)
    assert r.status_code == 202, r.text
    assert seen and seen[0]["agent_id"] == "worker"
    chain = json.loads(seen[0]["env"]["AAB_DELEGATION_CHAIN"])
    assert chain[0]["agent_instance"] == conductor.instance
    assert "AAB_PEP_TOKEN" not in seen[0]["env"]

    # 2. The worker, acting for the conductor, is bounded by the conductor's grant.
    own = plane.decide(worker.request(capability="db.write", verb="update"), _pep())
    assert own["decision"] == "allow"
    delegated = plane.decide(worker.request(capability="db.write", verb="update", chain=chain), _pep())
    assert (delegated["decision"], delegated["reason"]) == ("deny", "delegation intersection denied")
    assert plane.decide(worker.request(capability="db.read", verb="get", chain=chain), _pep())["decision"] == "allow"

    # 3. Out of grant (restricted target): refused, never runs.
    n = len(seen)
    r = client.post("/api/v1/agents/vault-admin/invoke", json={"prompt": "x", "caller_id": "c"}, headers=headers)
    assert r.status_code == 403 and r.json()["detail"]["reason"] == "classification exceeds ceiling"
    assert len(seen) == n

    # 4. Recorded and verifiable.
    decisions = [rec for rec in plane.ledger.iter_all() if rec["kind"] == "decision"]
    assert [d["pep"] for d in decisions].count("a2a-gateway") == 2
    assert plane.ledger.verify()["ok"]


def _pep():
    from aab.engine import PepCaller

    return PepCaller("worker-runtime", frozenset({"pep"}))
