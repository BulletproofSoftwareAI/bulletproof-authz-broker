"""Credential broker (PRD §5.4, App. A.4, F0.4).

On an allow whose capability has a credential mapping, the decision carries an
``inject_credential`` obligation naming a ``credential_id`` — never the secret.
The PEP that received the decision (and only that PEP) redeems it once, before
the decision expires, over ``POST /v1/credentials/redeem``; the broker fetches
a short-lived scoped credential from the backend at that moment and hands it
to the PEP, which injects it into the outgoing call. The agent never sees it,
and it never enters a log line or the ledger (the ledger records the ref).

Backends
--------
``dev://<name>``
    In-process random token per redemption. Development and tests only; the
    PDP refuses ``dev://`` refs unless ``AAB_ALLOW_DEV_CREDENTIALS=1``.
``vault://<path>`` / ``vault+post://<path>``
    HashiCorp Vault HTTP API: ``GET`` (or ``POST`` with ``{"ttl": "<n>s"}``)
    ``$VAULT_ADDR/v1/<path>``. Point the path at a dynamic secrets role — for
    SPIFFE SVIDs, the Vault SPIFFE secrets engine role's issue path; for a
    database, ``database/creds/<role>``. The broker authenticates with its own
    token (``AAB_VAULT_TOKEN`` or ``AAB_VAULT_TOKEN_FILE``), which stays in
    the PDP process.
"""

from __future__ import annotations

import os
import secrets
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Optional, Protocol

import httpx

from .ids import new_id


class BrokerError(RuntimeError):
    """Redemption refused or the backend failed. Messages are safe to return."""


@dataclass
class IssuedCredential:
    material: dict = field(repr=False)
    expires_at: float
    lease_id: Optional[str] = None

    def __repr__(self) -> str:  # never print secrets
        return f"IssuedCredential(expires_at={self.expires_at}, lease_id={'set' if self.lease_id else None})"


class Backend(Protocol):
    def issue(self, path: str, ttl_s: int, post: bool) -> IssuedCredential: ...


class DevBackend:
    def issue(self, path: str, ttl_s: int, post: bool) -> IssuedCredential:
        return IssuedCredential({"token": "dev_" + secrets.token_urlsafe(24), "name": path}, time.time() + ttl_s)


class VaultBackend:
    def __init__(self, addr: str, token: str, namespace: Optional[str] = None, timeout_s: float = 3.0, verify: Any = True):
        if not addr.startswith("https://") and not os.environ.get("AAB_VAULT_ALLOW_HTTP"):
            raise BrokerError("VAULT_ADDR must be https:// (set AAB_VAULT_ALLOW_HTTP=1 only for local development)")
        self.addr = addr.rstrip("/")
        self._token = token
        self.namespace = namespace
        self._client = httpx.Client(timeout=timeout_s, verify=verify, follow_redirects=False)

    def issue(self, path: str, ttl_s: int, post: bool) -> IssuedCredential:
        headers = {"X-Vault-Token": self._token}
        if self.namespace:
            headers["X-Vault-Namespace"] = self.namespace
        url = f"{self.addr}/v1/{path}"
        try:
            if post:
                r = self._client.post(url, headers=headers, json={"ttl": f"{ttl_s}s"})
            else:
                r = self._client.get(url, headers=headers)
        except httpx.HTTPError as exc:
            raise BrokerError("credential backend unavailable") from exc
        if r.status_code != 200:
            raise BrokerError(f"credential backend refused the request (HTTP {r.status_code})")
        try:
            doc = r.json()
        except ValueError as exc:
            raise BrokerError("credential backend returned non-JSON") from exc
        data = doc.get("data") or {}
        if isinstance(data.get("data"), dict):  # KV v2
            data = data["data"]
        lease = int(doc.get("lease_duration") or ttl_s)
        return IssuedCredential(dict(data), time.time() + min(lease, ttl_s), doc.get("lease_id") or None)


def backend_from_env() -> Optional[Backend]:
    addr = os.environ.get("VAULT_ADDR")
    if not addr:
        return None
    token = os.environ.get("AAB_VAULT_TOKEN", "")
    tf = os.environ.get("AAB_VAULT_TOKEN_FILE")
    if not token and tf:
        with open(tf, encoding="utf-8") as fh:
            token = fh.read().strip()
    if not token:
        raise BrokerError("VAULT_ADDR is set but no AAB_VAULT_TOKEN / AAB_VAULT_TOKEN_FILE")
    return VaultBackend(addr, token, os.environ.get("VAULT_NAMESPACE"), verify=os.environ.get("VAULT_CACERT") or True)


@dataclass
class _Pending:
    decision_id: str
    ref: str
    ttl_s: int
    inject: str
    pep: str
    expires_at: float
    used: bool = False


class CredentialBroker:
    def __init__(self, vault: Optional[Backend] = None, allow_dev: Optional[bool] = None):
        self.vault = vault
        self.dev = DevBackend()
        self.allow_dev = os.environ.get("AAB_ALLOW_DEV_CREDENTIALS") == "1" if allow_dev is None else allow_dev
        self._pending: dict[str, _Pending] = {}
        self._lock = threading.Lock()

    def can_issue(self, ref: str) -> bool:
        if ref.startswith("dev://"):
            return self.allow_dev
        return self.vault is not None

    def register(self, decision_id: str, ref: str, ttl_s: int, inject: str, pep: str, valid_for_s: int) -> str:
        cid = new_id("crd")
        with self._lock:
            now = time.time()
            for k in [k for k, p in self._pending.items() if p.expires_at < now]:
                del self._pending[k]
            self._pending[cid] = _Pending(decision_id, ref, ttl_s, inject, pep, now + valid_for_s)
        return cid

    def redeem(self, credential_id: str, decision_id: str, pep: str) -> tuple[_Pending, IssuedCredential]:
        with self._lock:
            p = self._pending.get(credential_id)
            if p is None or p.decision_id != decision_id or p.pep != pep:
                raise BrokerError("no such credential obligation for this PEP")
            if p.used:
                raise BrokerError("credential obligation already redeemed")
            if time.time() > p.expires_at:
                raise BrokerError("credential obligation expired")
            p.used = True
        scheme, path = p.ref.split("://", 1)
        if scheme == "dev":
            if not self.allow_dev:
                raise BrokerError("dev credentials are disabled")
            return p, self.dev.issue(path, p.ttl_s, False)
        if self.vault is None:
            raise BrokerError("no credential backend configured")
        return p, self.vault.issue(path, p.ttl_s, scheme == "vault+post")
