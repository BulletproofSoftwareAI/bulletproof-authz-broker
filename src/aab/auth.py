"""Caller authentication for the PDP's own API.

Bearer tokens, stored only as SHA-256 hashes in ``AAB_TOKENS_FILE``::

    tokens:
      - name: a2a-gateway          # recorded as `pep` / `human_actor`
        sha256: 9f86d0…            # sha256 hex of the token
        roles: [pep]
        expires_at: "2027-01-01T00:00:00Z"   # optional, RFC 3339 UTC; refused from then on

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
prints it once. Tokens are only ever minted on the host; a running node can
re-read this file (``POST /v1/tokens/reload``) and revoke a token
(``POST /v1/tokens/{name}/revoke``), which it remembers by
:func:`token_fingerprint` in its signed ledger, so a revocation survives a
restart without the file being writable.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import unicodedata
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import yaml

ROLES = frozenset({"pep", "attest_x509", "operator", "approver", "auditor", "responder"})
#: Roles held by machines (enforcement points, automated responders), never by a person at the console.
MACHINE_ROLES = frozenset({"pep", "attest_x509", "responder"})
_FINGERPRINT_LABEL = b"aab.token.fingerprint.v1\x00"


class AuthConfigError(ValueError):
    pass


@dataclass(frozen=True)
class TokenEntry:
    name: str
    sha256: bytes
    roles: frozenset[str]
    expires_at: Optional[datetime] = None  # aware, UTC

    def expired(self, now: datetime) -> bool:
        return self.expires_at is not None and now >= self.expires_at

    @property
    def fingerprint(self) -> str:
        return token_fingerprint(self.sha256)


def token_fingerprint(sha256: bytes) -> str:
    """What a revocation names: a domain-separated digest of the stored hash.

    Not the stored hash itself, so ledger exports and the SIEM stream never
    carry the value the tokens file authenticates with; one-way, so it reveals
    nothing the stored hash would not. A token minted again under the same name
    has a new hash, hence a new fingerprint, and is not revoked.
    """
    return hashlib.sha256(_FINGERPRINT_LABEL + sha256).hexdigest()


def format_utc(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_utc(value: object, what: str) -> datetime:
    """An RFC 3339 timestamp in UTC (``Z`` or ``+00:00``); YAML may already have parsed it."""
    if isinstance(value, datetime):
        dt = value
    elif isinstance(value, str) and "T" in value.upper():
        try:
            dt = datetime.fromisoformat(value.strip().replace("z", "Z").replace("Z", "+00:00"))
        except ValueError:
            raise AuthConfigError(f"{what} must be an RFC 3339 UTC timestamp such as 2027-01-01T00:00:00Z") from None
    else:
        raise AuthConfigError(f"{what} must be an RFC 3339 UTC timestamp such as 2027-01-01T00:00:00Z")
    if dt.tzinfo is None or dt.utcoffset() != timezone.utc.utcoffset(None):
        raise AuthConfigError(f"{what} must be in UTC (end it with Z)")
    return dt.astimezone(timezone.utc)


def token_name_problem(name: str) -> Optional[str]:
    """Why ``name`` cannot be a token name, or None.

    A name is a URL path segment (``POST /v1/tokens/{name}/revoke``) and the human actor in
    the ledger, so it may not contain ``/``, control characters, or leading or trailing
    whitespace. The answer never quotes the name.
    """
    if "/" in name:
        return "must not contain '/'"
    if any(unicodedata.category(c) == "Cc" for c in name):
        return "must not contain control characters"
    if name != name.strip():
        return "must not start or end with whitespace"
    return None


class TokenStore:
    def __init__(self, entries: list[TokenEntry]):
        names = [e.name for e in entries]
        if len(names) != len(set(names)):
            raise AuthConfigError("token names must be unique")
        self.entries = entries

    @classmethod
    def load(cls, path: str | os.PathLike) -> "TokenStore":
        """Read and validate a tokens file; any problem with its content is an :class:`AuthConfigError`.

        Read errors (OSError, UnicodeDecodeError) and YAML syntax errors (``yaml.YAMLError``)
        propagate as they are. A value YAML itself cannot build (a timestamp such as
        ``2027-13-45T00:00:00Z``) or a wrongly shaped entry becomes an AuthConfigError whose
        message never quotes the file, which may hold hashes.
        """
        text = Path(path).read_text(encoding="utf-8")
        try:
            return cls._from_doc(yaml.safe_load(text) or {})
        except AuthConfigError:
            raise
        except (TypeError, ValueError) as exc:
            raise AuthConfigError(f"tokens file holds a value that cannot be read ({type(exc).__name__}), such as an impossible date") from None

    @classmethod
    def _from_doc(cls, doc: object) -> "TokenStore":
        if not isinstance(doc, dict) or not isinstance(doc.get("tokens", []), list):
            raise AuthConfigError("tokens file must contain a 'tokens' list")
        entries = []
        for i, t in enumerate(doc.get("tokens", []), 1):
            if not isinstance(t, dict) or set(t) - {"name", "sha256", "roles", "expires_at"}:
                raise AuthConfigError("each token is {name, sha256, roles[, expires_at]}")
            name, h, roles = t.get("name"), t.get("sha256"), t.get("roles")
            if not isinstance(name, str) or not name or len(name) > 100:
                raise AuthConfigError(f"token {i}: name must be a non-empty string of at most 100 characters")
            bad = token_name_problem(name)
            if bad:
                raise AuthConfigError(f"token {i}: name {bad}")
            if not isinstance(h, str) or len(h) != 64 or any(c not in "0123456789abcdef" for c in h):
                raise AuthConfigError(f"token {name}: sha256 must be 64 lower-case hex characters")
            if not isinstance(roles, list) or not roles or not all(isinstance(r, str) for r in roles) or not set(roles) <= ROLES:
                raise AuthConfigError(f"token {name}: roles must be a non-empty list of role names from {sorted(ROLES)}")
            expires = t.get("expires_at")
            expires_at = parse_utc(expires, f"token {name}: expires_at") if expires is not None else None
            entries.append(TokenEntry(name, bytes.fromhex(h), frozenset(roles), expires_at))
        return cls(entries)

    def get(self, name: str) -> Optional[TokenEntry]:
        return next((e for e in self.entries if e.name == name), None)

    def authenticate(self, token: Optional[str]) -> Optional[TokenEntry]:
        """The entry whose stored hash matches ``token`` (expiry and revocation are the caller's check)."""
        h = token_hash(token)
        if h is None:
            return None
        found = None
        for e in self.entries:  # no early exit: timing does not reveal position
            if hmac.compare_digest(h, e.sha256):
                found = e
        return found


def token_hash(token: Optional[str]) -> Optional[bytes]:
    """SHA-256 of a presented token, or None for an empty or oversized one."""
    if not token or len(token) > 512:
        return None
    return hashlib.sha256(token.encode("utf-8", "surrogatepass")).digest()


def same_token(token: Optional[str], sha256: bytes) -> bool:
    """Does ``token`` hash to ``sha256``? Constant time."""
    h = token_hash(token)
    return hmac.compare_digest(h if h is not None else b"\x00" * 32, sha256) and h is not None


def mint_token() -> tuple[str, str]:
    """(token, sha256 hex) — the token is shown once and never stored."""
    token = "aab_" + secrets.token_urlsafe(32)
    return token, hashlib.sha256(token.encode()).hexdigest()
