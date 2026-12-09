# bulletproof-authz-broker

The agent authorization control plane for the Bulletproof suite — it decides and enforces **what an authenticated agent may do**, on whose behalf, within what bounds, with a signed, non-repudiable record of every decision.

Identity providers prove *who* an agent is. This component is the missing layer that enforces *what it may do* under policy — the thing that lets a team safely put autonomous agents into production.

## Shape

One control plane, adapters in front of it:

- **Control plane (PDP)** — decision, delegation intersection, credential broker, signed ledger. *(Phase 0)*
- **A2A adapter** — `bulletproof-a2a-gateway`, refactored to call the control plane. *(Phase 0)*
- **Web adapter** — governs actions on fetched content; uses `bulletproof-markdown-for-agents` to defang ingest. *(Phase 1)*
- **Email adapter** — fronts and governs inbound/outbound mail; takes the human off the security boundary. *(Phase 2)*
- **Federation** — independent operators each run a node and interoperate under a shared trust fabric. *(Phase 3)*

The gateway and the markdown converter are **unified under** the control plane, not merged into it: the gateway's decision logic is extracted into the PDP; the converter stays a standalone dependency.

## Core principles

1. Identity is the gate, not telemetry.
2. Enforce at the boundary, never in the agent's reasoning.
3. Deny by default.
4. The agent never holds the secret — credentials are brokered on allow.
5. Observe before enforce — policy is proposed from real activity.
6. Fast or bypassed — latency and DX are survival requirements.
7. One gate, three faces — A2A, web, and email funnel to the same decision and the same evidence trail.
8. Local by default, federated by choice.

## Spec

The full product specification — all phases (0–3), user journeys, features with acceptance criteria, non-functional requirements, roadmap, and technical-contract appendices — is in [`docs/PRD.md`](docs/PRD.md).

Working name: Agent Authorization Broker (AAB). Final name TBD.
