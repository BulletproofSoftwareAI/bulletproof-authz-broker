"""Caller authentication for the PDP's own API.

Bearer tokens, stored only as SHA-256 hashes in ``AAB_TOKENS_FILE``::

    tokens:
      - name: a2a-gateway          # recorded as `pep` / `human_actor`
        sha256: 9f86d0…            # sha256 hex of the token
        roles: [pep]

Roles
-----
``pep``          call /v1/decide, redeem credentials, report observations/outages
``attest_x509``  (with pep) vouch for an mTLS-verified X.509-SVID
``operator``     freeze/unfreeze, reload policy, propose baselines, read feed
``approver``     approve/reject escalations (the token name is the human actor)
``auditor``      read feed, replay, verify the ledger
``responder``    freeze; unfreeze only what a responder froze (for an automated
                 responder such as AgentXDR, instead of a full operator token)

Tokens are compared in constant time. ``aab token create`` mints one and
prints it once.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

import yaml

ROLES = frozenset({"pep", "attest_x509", "operator", "approver", "auditor", "responder"})


class AuthConfigError(ValueError):
    pass


@dataclass(frozen=True)
class TokenEntry:
    name: str
    sha256: bytes
    roles: frozenset[str]


class TokenStore:
    def __init__(self, entries: list[TokenEntry]):
        names = [e.name for e in entries]
        if len(names) != len(set(names)):
            raise AuthConfigError("token names must be unique")
        self.entries = entries

    @classmethod
    def load(cls, path: str | os.PathLike) -> "TokenStore":
        doc = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
        if not isinstance(doc, dict) or not isinstance(doc.get("tokens", []), list):
            raise AuthConfigError("tokens file must contain a 'tokens' list")
        entries = []
        for t in doc.get("tokens", []):
            if not isinstance(t, dict) or set(t) - {"name", "sha256", "roles"}:
                raise AuthConfigError("each token is {name, sha256, roles}")
            name, h, roles = t.get("name"), t.get("sha256"), t.get("roles")
            if not isinstance(name, str) or not name or len(name) > 100:
                raise AuthConfigError("token name must be a non-empty string")
            if not isinstance(h, str) or len(h) != 64 or any(c not in "0123456789abcdef" for c in h):
                raise AuthConfigError(f"token {name}: sha256 must be 64 lower-case hex characters")
            if not isinstance(roles, list) or not roles or not set(roles) <= ROLES:
                raise AuthConfigError(f"token {name}: roles must be a non-empty subset of {sorted(ROLES)}")
            entries.append(TokenEntry(name, bytes.fromhex(h), frozenset(roles)))
        return cls(entries)

    def authenticate(self, token: Optional[str]) -> Optional[TokenEntry]:
        if not token or len(token) > 512:
            return None
        h = hashlib.sha256(token.encode("utf-8", "surrogatepass")).digest()
        found = None
        for e in self.entries:  # no early exit: timing does not reveal position
            if hmac.compare_digest(h, e.sha256):
                found = e
        return found


def mint_token() -> tuple[str, str]:
    """(token, sha256 hex) — the token is shown once and never stored."""
    token = "aab_" + secrets.token_urlsafe(32)
    return token, hashlib.sha256(token.encode()).hexdigest()
