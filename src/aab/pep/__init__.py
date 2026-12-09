"""Policy Enforcement Points: the adapters in front of the PDP (PRD App. A.5).

* :mod:`aab.pep.client` — the PEP contract any adapter or tool hook embeds:
  block on ``/v1/decide``, trust only the signed decision, fail closed.
* :mod:`aab.pep.a2a` — helpers for the A2A gateway (Phase 0).
* :mod:`aab.pep.web` — the web adapter (Phase 1).
* :mod:`aab.pep.email` — the email adapter (Phase 2).
"""
