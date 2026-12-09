"""Time-ordered identifiers (ULID layout, Crockford base32).

``dcn_01J…`` decision ids sort by creation time, which keeps the ledger and
the live feed naturally ordered and makes ids unguessable (80 random bits).
"""

from __future__ import annotations

import secrets
import time

_CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"


def ulid(now_ms: int | None = None) -> str:
    ts = int(time.time() * 1000) if now_ms is None else now_ms
    value = (ts << 80) | secrets.randbits(80)
    out = []
    for _ in range(26):
        value, r = divmod(value, 32)
        out.append(_CROCKFORD[r])
    return "".join(reversed(out))


def new_id(prefix: str) -> str:
    return f"{prefix}_{ulid()}"


def decision_id() -> str:
    return new_id("dcn")


def reference_id() -> str:
    """Opaque reference handed to a caller in place of internal error detail."""
    return secrets.token_hex(8)
