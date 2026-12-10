"""Agent Authorization Broker (AAB) — the agent authorization control plane.

One control plane (the PDP) with adapters (PEPs) in front of it: A2A, web,
email, and federation all call the same decision core and write to the same
signed, hash-chained ledger. See docs/PRD.md.
"""

__version__ = "0.2.2"
