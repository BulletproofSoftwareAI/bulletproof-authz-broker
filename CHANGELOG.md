# Changelog

All notable changes to `bulletproof-authz-broker` are recorded here. The project follows
[Semantic Versioning](https://semver.org/). The version has one source,
`src/aab/__init__.py` (`__version__`); `pyproject.toml` reads it.

## 0.1.0 — 2026-12-09 — first release

The agent authorization control plane (AAB), phases 0–3 of [docs/PRD.md](docs/PRD.md).

### Control plane (phase 0)

- `POST /v1/decide`: authenticate, bind identity to agent class, check the delegation chain,
  authorize, record. Every decision is signed by the node's Ed25519 key and echoes exactly what
  was decided.
- Four-axis grants (capability/verb, classification ceiling, reach, time) plus spend budgets;
  delegation is intersected pointwise.
- Identity: SPIFFE JWT-/X.509-SVID, `did:key` proof of possession, signed agent cards.
- Signed, hash-chained SQLite ledger with feed, SSE stream, replay and freeze; escalations with
  single-use human approvals.
- Credential broker (Vault; the dev backend is gated), redeemed once by the PEP.
- Observe → propose → enforce, with strict policy validation and safe reload.
- `aab` CLI, role-based tokens (`pep`, `operator`, `approver`, `auditor`) stored as SHA-256
  hashes, SIEM forwarding, sanitized errors and logs.

### Adapters

- PEP library that verifies every decision and fails closed.
- A2A: the `bulletproof-a2a-gateway` change, merged upstream as gateway PR #17 and released in
  gateway 1.2.17. The end-to-end test runs against a real gateway checkout
  (`AAB_GATEWAY_CHECKOUT`).
- Web (phase 1): authorized, SSRF-checked ingest through `bulletproof-markdown-for-agents`;
  envelope verification; content-derived actions decided on policy alone.
- Email (phase 2): DMARC/DKIM sender authentication, signed typed intents re-derived and spent
  once by the PDP, non-actionable legacy triage, sealed outbound mail.

### Federation (phase 3)

- Published cards, portable decisions, peer ceilings, discovery with quarantine,
  evidence-backed reputation, cross-node reconstruction from ledger exports.

### Packaging

- Hash-pinned `requirements.txt` compiled from `requirements.in`; hash-pinned Dockerfile; CI.
- `cryptography` locked at 50.0.2 (range `>=50.0.2,<51.0`): HIGH CVE-2026-69247,
  CVE-2026-69249 and GHSA-537c-gmf6-5ccf affect the 46.0.7 locked before release.
- The image applies pending Debian security updates at build time (`apt-get upgrade`). It
  passes the suite's release rule (`image-risk.py`): no HIGH/CRITICAL with a fix and none in a
  Python package. [docs/SECURITY-ACCEPTED-RISK.md](docs/SECURITY-ACCEPTED-RISK.md) lists the 47
  HIGH (0 CRITICAL) accepted in Debian 13.8 base packages that have no upstream fix.
- Docs: [ARCHITECTURE](docs/ARCHITECTURE.md), [OPERATIONS](docs/OPERATIONS.md), example policy
  under `examples/`.
