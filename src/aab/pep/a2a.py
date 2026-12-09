"""A2A adapter helpers (PRD App. B.1).

The A2A gateway is the PEP for agent-to-agent calls. The calling agent sends
its principal (with identity proof) and, when acting for another agent, its
delegation chain, as two headers:

``X-AAB-Principal``   base64url(JSON principal, as in App. A.1)
``X-AAB-Delegation``  base64url(JSON list of delegation links) — optional

The gateway builds ``action = a2a.invoke:invoke`` on resource
``agent:<target agent id>`` and blocks on ``/v1/decide``. On allow it hands the
invoked agent the extended chain (``AAB_DELEGATION_CHAIN``) so the child's own
calls are evaluated as the intersection with its caller (App. A.2).

The patch for ``bulletproof-a2a-gateway`` (integrations/a2a-gateway/) embeds a
self-contained version of this contract so the gateway does not depend on
this package; these helpers are the same contract for other A2A runtimes and
for agents building their headers.
"""

from __future__ import annotations

import base64
import json
from typing import Any, Optional

PRINCIPAL_HEADER = "X-AAB-Principal"
DELEGATION_HEADER = "X-AAB-Delegation"
CHAIN_ENV = "AAB_DELEGATION_CHAIN"
MAX_HEADER_BYTES = 48_000


def encode_header(value: Any) -> str:
    return base64.urlsafe_b64encode(json.dumps(value, separators=(",", ":")).encode()).rstrip(b"=").decode()


def decode_header(value: Optional[str]) -> Any:
    if value is None:
        return None
    if len(value) > MAX_HEADER_BYTES:
        raise ValueError("header too large")
    raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    return json.loads(raw)


def a2a_request(principal: dict, target_agent_id: str, chain: Optional[list] = None, *, classification: str = "internal", reach: str = "internal") -> dict:
    return {
        "principal": principal,
        "delegation_chain": chain or [],
        "action": {"capability": "a2a.invoke", "verb": "invoke"},
        "resource": {"id": f"agent:{target_agent_id}", "classification": classification},
        "context": {"reach": reach},
        "surface": "a2a",
    }


def child_chain(chain: Optional[list], caller_instance: str, decision_id: str) -> list:
    """The chain the invoked agent presents: the caller's chain plus this hop."""
    return list(chain or []) + [{"agent_instance": caller_instance, "decision_id": decision_id}]
