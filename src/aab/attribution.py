"""Who a ledger record may be charged to.

A decision record's ``principal`` is what the caller *claimed*. The ledger keeps
the claim exactly as sent (it is evidence), and records two outcomes beside it:

* ``principal.identity.verified`` is false when the identity proof did not
  verify. Anyone can send an ``X-AAB-Principal`` header naming any agent, so the
  claimed class and instance prove nothing.
* ``reason`` is ``identity not bound to agent class`` with one of the
  :data:`UNBOUND_DETAILS` when a proof verified but that identity is not bound to
  the class it claimed (or the class is not enrolled). A ``did:key`` costs
  nothing to make, so the class and instance it names prove nothing either.
* ``reason`` is ``identity not bound to agent class`` with
  :data:`INSTANCE_OWNED_DETAIL` when a bound identity named an
  ``agent_instance`` that belongs to another identity. The class claim held, so
  the record stays the class's (a detector should see a bound key probing other
  names); only the instance is filed under ``unverified:<name>``. The
  same reason also covers a bound identity running an unpinned or mis-attested
  *version*; that agent is who it says it is, and stays attributed.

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

#: The binding denials in which the identity was never tied to the class it named
#: (``engine.ControlPlane._check_binding`` uses these constants).
NOT_ENROLLED_DETAIL = "agent class is not enrolled in policy"
NOT_BOUND_DETAIL = "verified identity is not bound to this agent class"
CARD_CLASS_DETAIL = "agent card attests a different agent class"
UNBOUND_DETAILS = (NOT_ENROLLED_DETAIL, NOT_BOUND_DETAIL, CARD_CLASS_DETAIL)
#: The class claim held but the agent_instance name belongs to another identity:
#: the record is the class's, but not the named instance's.
INSTANCE_OWNED_DETAIL = "agent_instance is bound to another identity"

#: SQL over ``records.body``: true for a decision whose principal must not be attributed,
#: false otherwise (never NULL). Bind :data:`UNATTRIBUTABLE_PARAMS` in order.
UNATTRIBUTABLE_SQL = (
    "(kind = 'decision' AND (coalesce(json_extract(body, '$.principal.identity.verified'), 1) = 0"
    " OR (coalesce(json_extract(body, '$.reason'), '') = ? AND coalesce(json_extract(body, '$.detail'), '') IN ("
    + ", ".join("?" * len(UNBOUND_DETAILS))
    + "))))"
)
UNATTRIBUTABLE_PARAMS = (BINDING_REASON, *UNBOUND_DETAILS)

#: The same, for the instance a decision names: also true for an instance-owned
#: denial. Bind :data:`INSTANCE_UNATTRIBUTABLE_PARAMS` in order.
INSTANCE_UNATTRIBUTABLE_SQL = (
    f"({UNATTRIBUTABLE_SQL} OR (kind = 'decision' AND coalesce(json_extract(body, '$.reason'), '') = ?"
    " AND coalesce(json_extract(body, '$.detail'), '') = ?))"
)
INSTANCE_UNATTRIBUTABLE_PARAMS = (*UNATTRIBUTABLE_PARAMS, BINDING_REASON, INSTANCE_OWNED_DETAIL)


def attributable(record: dict) -> bool:
    """True unless the record says its principal's claim did not hold."""
    if record.get("kind", "decision") != "decision":
        return True
    principal = record.get("principal")
    identity = principal.get("identity") if isinstance(principal, dict) else None
    if isinstance(identity, dict) and identity.get("verified") is False:
        return False
    return not (record.get("reason") == BINDING_REASON and record.get("detail") in UNBOUND_DETAILS)


def instance_attributable(record: dict) -> bool:
    """True unless the record's agent_instance claim did not hold."""
    if not attributable(record):
        return False
    return not (record.get("kind", "decision") == "decision" and record.get("reason") == BINDING_REASON and record.get("detail") == INSTANCE_OWNED_DETAIL)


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

    An attributable principal is returned as recorded, except that an
    instance-owned denial's instance becomes ``unverified:<claimed>``. Otherwise
    its class and instance become those labels and ``verified`` is false.
    """
    principal = record.get("principal")
    p = dict(principal) if isinstance(principal, dict) else {}
    if attributable(record):
        if not instance_attributable(record):
            p["agent_instance"] = unverified_label(p.get("agent_instance"))
        return p
    p["agent_class"] = unverified_label(p.get("agent_class"))
    p["agent_instance"] = unverified_label(p.get("agent_instance"))
    p["verified"] = False
    return p
