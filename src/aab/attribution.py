"""Who a ledger record may be charged to.

A decision record's ``principal`` is what the caller *claimed*. The ledger keeps
the claim exactly as sent (it is evidence), and records two outcomes beside it:

* ``principal.identity.verified`` is false when the identity proof did not
  verify. Anyone can send an ``X-AAB-Principal`` header naming any agent, so the
  claimed class and instance prove nothing.
* ``reason`` is ``identity not bound to agent class`` when a proof verified but
  that identity is not bound to the class it claimed. A ``did:key`` costs nothing
  to make, so the class and instance it names prove nothing either.

Neither may be counted, replayed or shown as the named agent's activity. Views
file them under ``unverified:<claimed name>`` instead, so an impersonation
attempt stays visible without landing in the impersonated agent's history.
Records that carry no such outcome (control records, older emitters) are
attributed as written.
"""

from __future__ import annotations

from typing import Any, Optional

#: Prefix of the label a non-attributable principal is filed under.
UNVERIFIED_PREFIX = "unverified:"
#: ``engine.REASONS["identity"]`` and ``engine.REASONS["binding"]`` (pinned by tests/test_attribution.py).
IDENTITY_REASON = "identity not verified"
BINDING_REASON = "identity not bound to agent class"

#: SQL over ``records.body``: true for a decision whose principal must not be attributed.
#: Takes one parameter, :data:`BINDING_REASON`.
UNATTRIBUTABLE_SQL = (
    "(kind = 'decision' AND (json_extract(body, '$.principal.identity.verified') = 0"
    " OR json_extract(body, '$.reason') = ?))"
)


def attributable(record: dict) -> bool:
    """True unless the record says its principal's claim did not hold."""
    if record.get("kind", "decision") != "decision":
        return True
    principal = record.get("principal")
    identity = principal.get("identity") if isinstance(principal, dict) else None
    if isinstance(identity, dict) and identity.get("verified") is False:
        return False
    return record.get("reason") != BINDING_REASON


def unverified_label(name: Optional[str]) -> Optional[str]:
    """``unverified:<name>``; None stays None, and a label is never prefixed twice."""
    if name is None:
        return None
    name = str(name)
    return name if name.startswith(UNVERIFIED_PREFIX) else UNVERIFIED_PREFIX + name


def is_unverified_label(name: Optional[str]) -> bool:
    return isinstance(name, str) and name.startswith(UNVERIFIED_PREFIX)


def strip_label(name: str) -> str:
    """The claimed name inside an ``unverified:`` label."""
    return name[len(UNVERIFIED_PREFIX):] if is_unverified_label(name) else name


def attributed_principal(record: dict) -> dict[str, Any]:
    """The record's principal as views may show it.

    An attributable principal is returned as recorded. Otherwise its class and
    instance become ``unverified:<claimed>`` labels and ``verified`` is false.
    """
    principal = record.get("principal")
    p = dict(principal) if isinstance(principal, dict) else {}
    if attributable(record):
        return p
    p["agent_class"] = unverified_label(p.get("agent_class"))
    p["agent_instance"] = unverified_label(p.get("agent_instance"))
    p["verified"] = False
    return p
