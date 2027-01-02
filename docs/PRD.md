# Agent Authorization Broker — Product Specification

**Component:** `bulletproof-authz-broker`
**Scope:** Full product, all phases (0–3)
**Status:** Draft for review
**Updated:** 2026-12-09
**Working name:** Agent Authorization Broker (AAB). Final name TBD.

> This is the authoritative, all-phases product spec. It supersedes the earlier Phase 0-only draft.

---

## 1. Overview and vision

The Authorization Broker is the control plane that decides and enforces **what an authenticated agent is allowed to do** — on whose behalf, within what bounds — with a signed, non-repudiable record of every decision. Identity providers prove *who* an agent is; AAB is the missing layer that enforces *what it may do* under policy.

It is **one control plane with adapters in front of it.** A2A, web, and email are separate enforcement points that all call the same decision core and write to the same signed ledger. A fourth phase federates independent nodes into a shared trust fabric.

The arc, start to finish:

- **Phase 0 — Control plane + A2A adapter.** The decision core, the four-axis grant, delegation intersection, credential brokering, the signed ledger, and the first adapter (agent-to-agent).
- **Phase 1 — Web adapter.** Agents consume and act on the open web safely: untrusted content defanged on ingest, actions governed by policy.
- **Phase 2 — Email adapter.** Inbound and outbound mail governed; the human comes off the security boundary; legacy mail fronted and triaged.
- **Phase 3 — Federation.** Independent operators each run a node, keep their data local, and interoperate under a shared trust fabric — the agentic internet made governable.

**Design stance:** governance is a vitamin, so this product is built as a painkiller — the thing that lets a team safely put autonomous agents into production and sleep at night, and ultimately lets agents transact across organizations with a record that makes the whole thing auditable and insurable.

This is extraction-and-hardening, not greenfield: the decision logic is lifted out of `bulletproof-a2a-gateway` into a reusable core, the gateway becomes the first adapter, and `bulletproof-markdown-for-agents` becomes the web adapter's ingest stage.

---

## 2. Users and pain

The buyer and the user are different people; the product must win both.

| Who | Pain today | What AAB gives them |
| --- | --- | --- |
| Platform / agent team | Can't put autonomous agents in production — no containment, no record | Provable guardrail + replayable record: permission to ship |
| Security / risk owner (buyer) | Agents act on borrowed credentials, no audit, injection exposure | Identity as the gate, non-repudiable ledger, kill-switch |
| Developer (user) | Fears a prompt injection steals a key or an agent deletes data | Brokered credentials the agent never holds, deny-by-default, drop-in |
| On-call / ops | An agent misbehaves at 2am with no way to see or stop it | Live feed, one-button freeze, full replay |
| (Phase 2+) Business owner | Transactional email handled by people who get phished | Agent-mediated, policy-bound correspondence; humans decide, not parse |
| (Phase 3) Cross-org partner | No way to trust another org's agent | Verified cross-node identity and portable, signed decisions |

---

## 3. Product principles

1. **Identity is the gate, not telemetry.** The decision is enforced from verified identity, not logged beside an unenforced one.
2. **Enforce at the boundary, never in the agent's reasoning.** Agent reasoning is prompt-injectable and cannot self-limit.
3. **Deny by default.** No matching grant → deny.
4. **The agent never holds the secret.** Credentials are brokered at the boundary on allow.
5. **Observe before enforce.** Policy is proposed from watching real activity, not authored from a blank page.
6. **Fast or bypassed.** Latency and developer experience are survival requirements, not polish.
7. **One gate, three faces.** Every surface (A2A, web, email) funnels to the same decision and the same evidence trail; coherence comes from the shared core, not a monolith.
8. **Local by default, federated by choice.** Each operator keeps its own data and runs its own node; federation is opt-in and cooperative, never a central mandate.

---

## 4. Product architecture

### 4.1 Component boundaries

The product is one control plane with separately deployable pieces behind it. The test: *does the component authorize actions, or does it do something else?* Authorization is the control plane; everything else is an adapter or a dependency.

| Layer | Role | Built from | Standalone |
| --- | --- | --- | --- |
| Control plane (PDP) | Decision, delegation intersection, credential broker, signed ledger | Decision logic extracted from the A2A gateway | The shared core |
| A2A adapter | Enforces decisions on agent-to-agent calls | Existing gateway, calling the PDP | Yes (Phase 0) |
| Web adapter | Governs actions on fetched content | New thin layer + markdown converter | Yes (Phase 1) |
| Content converter | Sanitizes untrusted web/document content | `bulletproof-markdown-for-agents`, kept as-is | Yes — own repo |
| Email adapter | Fronts and governs inbound/outbound mail | New | Yes (Phase 2) |
| Federation layer | Cross-node identity, portable decisions, discovery | New | Yes (Phase 3) |

The gateway and the converter are **unified under** the control plane, not merged into it.

### 4.2 The decision lifecycle (shared by every adapter)

Every consequential action, on any surface, runs the same five steps:

1. **Authenticate** the agent and the principal it acts for (consume any identity: agent card, DID, SPIFFE).
2. **Authorize** on four axes — capability, data-classification ceiling, reach, time — intersected with the delegation chain.
3. **Broker** the credential on allow, so the agent never holds the secret.
4. **Decide** allow / deny / escalate, enforced at the boundary.
5. **Record** a signed, hash-chained decision in the ledger.

Adapters differ only in how the request arrives and what "action" and "resource" mean on that surface.

---

## 5. Cross-cutting capabilities (the product pillars)

These are introduced in Phase 0 and extended by later phases. They are the product; the adapters are how it reaches each surface.

### 5.1 Identity consumption
Accepts a verified principal from any provider (agent card, DID, SPIFFE/SVID). Issues no identity of its own. The principal is a triple: `agent_class`, `agent_version` (content hash of definition + manifest + transitive imports), `agent_instance` (per-invocation NHI id).

### 5.2 Authorization model
The four-axis grant — capability, data-classification ceiling, reach, time — plus delegation intersection, so a child can never exceed its parent. Full semantics in Appendix A.2. This is the heart of the product and is identical across all adapters.

### 5.3 Policy lifecycle: observe → propose → enforce
No one hand-writes policy from a blank page. The broker runs in **observe** mode (records, blocks nothing), proposes a **baseline grant** from what the agent actually did, the human approves, and it switches to **enforce**. Policy lives in a single versioned source of truth.

### 5.4 Credential broker
On an allow carrying a credential obligation, the broker mints/fetches a short-lived, single-purpose credential from vault (SPIFFE/SVID) and injects it at the boundary. The raw secret never enters agent-visible reasoning or logs.

### 5.5 Signed ledger and flight recorder
Every decision is a signed, hash-chained record. Surfaced not as a compliance audit log but as a **flight recorder**: a live activity feed across agents, time-travel replay of any action, and a one-button **freeze** that denies all further actions for a principal. Emits to the existing SIEM.

### 5.6 Human approval surface
Escalated actions surface with full context (who, on whose behalf, what, on what resource, why it escalated). The human approves or rejects; the decision and the human actor are recorded. This is the "confirm button" done well, and it is where humans touch the product daily.

### 5.7 Spend governor
When agents hold budgets, spend/budget caps are enforced as an authorization dimension (a fifth axis in the intersection). Prevents an agent burning budget or being scammed into a transaction.

### 5.8 Developer experience
A drop-in hook/SDK at the tool/transport boundary, sane deny-by-default config, a readable policy file, and a CLI (enroll, observe/enforce, inspect, freeze). The product must install in an afternoon and never get ripped out — DX is the moat.

---

## 6. Phases

### Phase 0 — Control plane + A2A adapter

**Goal:** every agent-to-agent action is authorized and recorded; identity is the gate.

**In scope:** the decision endpoint; four-axis grant; delegation intersection; credential brokering; signed ledger; observe→enforce; flight recorder (feed, replay, freeze); identity consumption; single-source policy; the A2A adapter on the existing gateway.

**Journeys:**
- *Install & first visibility (N=1):* a dev adds the hook to one agent; every action is recorded and visible; nothing blocked yet.
- *Observe → propose → enforce:* the broker proposes a baseline grant from observed activity; human approves; enforce begins.
- *Enforced operation:* a consequential call hits `/v1/decide`; allow/deny/escalate; credential brokered on allow; recorded.
- *Delegation:* a parent tasks a child; child authority = intersection; chain recorded.
- *Incident:* operator freezes a rogue agent in one click; replays its history.
- *Escalation:* out-of-policy action surfaces for human approval.

| # | Feature | Acceptance |
| --- | --- | --- |
| F0.1 | Decision endpoint | `/v1/decide` returns allow/deny/escalate; unknown action → deny |
| F0.2 | Four-axis evaluation | A violation of any single axis denies; each axis independently tested |
| F0.3 | Delegation intersection | Child denied any authority its parent lacks |
| F0.4 | Credential brokering | Short-lived cred injected at boundary; raw secret never agent-visible |
| F0.5 | Signed ledger | Hash chain verifies; any record replayable |
| F0.6 | Identity consumption | Accepts agent card / DID / SPIFFE; issues none |
| F0.7 | Single-source policy | All grants/tiers from one versioned source |
| F0.8 | A2A adapter | Every agent-to-agent call enforced; routing test proves no bypass |
| F0.9 | Observe mode | Records without blocking; proposes baseline policy |
| F0.10 | Flight recorder | Live feed, replay, one-button freeze |
| F0.11 | Drop-in onboarding | One agent under the broker with minimal config, value in minutes |
| F0.12 | Hot-path latency | Decision p99 within budget under representative load |

**Exit gate:** Phase 0 is stable on real agent-to-agent traffic; 100% of in-scope actions enforced; zero agent-held long-lived secrets; every allowed action recorded.

---

### Phase 1 — Web adapter

**Goal:** agents read and act on the open web without being hijacked by what they read, and without over-reaching where they act.

**Depends on:** Phase 0 stable. Reuses `bulletproof-markdown-for-agents` as the ingest-and-defang stage.

**What it governs:**
- **Ingest:** every fetched page/document is converted to clean markdown with prompt-injection detection, inside a nonced data envelope, before any model reads it. Fetched content is *data*, never instructions.
- **Reach:** which domains/endpoints an agent may fetch (anti-SSRF allowlist, from the envelope SEC controls) — the *reach* axis applied to the web.
- **Action:** what the agent may *do* as a result of what it read. An instruction discovered inside fetched content cannot authorize an action; only policy can. This closes the indirect-prompt-injection path.

**Journeys:**
- *Safe read:* agent requests a URL; adapter fetches within reach policy, defangs, returns typed content; the read is recorded.
- *Content-driven action blocked:* fetched content contains "now email the customer list"; the derived action hits `/v1/decide` and is denied because the agent's grant doesn't cover it — injection neutralized.
- *Governed action:* an in-policy action derived from a read (e.g., extract a figure, file a ticket) is allowed, brokered, recorded.

| # | Feature | Acceptance |
| --- | --- | --- |
| F1.1 | Defanged ingest | Fetched HTML/doc returned as clean markdown; injection flagged; nonced envelope intact |
| F1.2 | Reach enforcement | Fetch outside the allowlist denied (anti-SSRF); each case tested |
| F1.3 | Content-as-data | An instruction embedded in fetched content never authorizes an action; proven with an injection corpus |
| F1.4 | Action authorization | Actions derived from a read go through `/v1/decide` like any other |
| F1.5 | Unified record | Web reads and derived actions appear in the same ledger/feed as A2A |

**Exit gate:** agents operate against a live web corpus with zero successful indirect-injection escalations in the test set; all reads and derived actions recorded.

---

### Phase 2 — Email adapter

> **What is built:** the adapter runs standalone beside a mail server. It accepts typed intents a counterparty's agent signed. Prose is triaged and never translated into an intent, and an escalated intent cannot be completed by email ([EMAIL-ADAPTER.md](EMAIL-ADAPTER.md)). The text below is the design.

**Goal:** take the human off the interpret-and-authorize seat for mail; govern what an inbound message may make the receiving agent do; front legacy email so adoption doesn't require a greenfield world.

**Depends on:** Phases 0–1 proven; the request envelope generalized from synchronous HTTP to store-and-forward (async) semantics.

**What it governs:**
- **Inbound authentication:** every sender resolved to a verified identity where possible; unauthenticated senders treated as untrusted and quarantined/triaged.
- **Intent translation** (design; not built: only signed typed intents are accepted, and prose is triaged): prose turned into a typed, schema-validated intent; free text reserved for genuinely human messages; content defanged (Phase 1 ingest reused).
- **Capability-scoped action:** an inbound request can only trigger what the sender's identity is authorized for, within the four-axis grant — before it acts or escalates.
- **Fronting legacy mail:** ordinary mail received; routine auto-handled; narrow escalation to a human; verified counterparties upgrade to typed, signed, governed exchange.

**Journeys:**
- *Verified agent-to-agent mail:* a counterparty's verified agent sends a typed request; policy auto-settles it within bounds; reply sent agent-to-agent; recorded.
- *Unverified inbound:* an unauthenticated message is quarantined, triaged, summarized, and escalated only if it matters — no raw untrusted text reaches a human unparsed.
- *Phishing neutralized:* a spoofed "CFO" request to move money has no verified identity and no matching grant; it never reaches a human as an actionable ask.
- *Human decision:* a legitimate out-of-policy request surfaces pre-verified and pre-summarized for one human decision.

| # | Feature | Acceptance |
| --- | --- | --- |
| F2.1 | Sender authentication | Inbound resolved to a verified principal or flagged untrusted; spoof test blocked |
| F2.2 | Typed intents | Built: a signed typed intent is checked against a schema; prose is defanged, triaged and never becomes an action. Not built: prose → typed intent |
| F2.3 | Capability-scoped inbound | Inbound can only trigger authorized actions; out-of-grant → deny/escalate |
| F2.4 | Legacy fronting | Unauthenticated mail triaged and escalated narrowly; no unparsed untrusted text to a human |
| F2.5 | Async envelope | Anti-replay and integrity hold over store-and-forward, not just HTTP |
| F2.6 | Governed outbound | Agent-sent mail carries verifiable identity and is recorded |

**Exit gate:** inbound mail governed end-to-end; zero phishing/injection reaching a human as an actionable request in the test set; the human handles only pre-verified decisions.

---

### Phase 3 — Federation (optional)

**Goal:** independent operators each run a node, keep their data local, and interoperate — the agentic internet made governable. This is the open-world phase and carries the hardest trust questions.

**Depends on:** internal value demonstrated across Phases 0–2; an explicit sponsor decision to productize/open.

**What it adds:**
- **Cross-node identity:** node A verifies an agent presented by node B via signed agent cards, without B exposing its internals.
- **Portable decisions:** a signed decision from one node is verifiable by another; evidence trails cross-reference across nodes without a shared central store.
- **Discovery:** agents find each other's capabilities via published, signed agent cards — the contested design question is whether discovery is registry-mediated or fully decentralized.
- **Reputation:** cross-node signals on agent behavior, priced to resist spam/abuse.

**Journeys:**
- *Cross-org delegation:* an agent on node A delegates a bounded task to a verified agent on node B; each node enforces its own policy locally; both record; the result returns with a verifiable decision trail.
- *Trust decision:* node A decides whether to engage node B's agent based on verified identity + reputation, under A's own policy.

| # | Feature | Acceptance |
| --- | --- | --- |
| F3.1 | Cross-node identity | Node A verifies node B's agent via signed card; tamper/spoof rejected |
| F3.2 | Portable decision | A decision signed by one node verifies at another |
| F3.3 | Local enforcement | Each node enforces its own policy; no node accepts another's authority blindly |
| F3.4 | Discovery | Agents discover capabilities via signed cards; unsigned/unknown quarantined |
| F3.5 | Cross-node evidence | A cross-org interaction is reconstructable from both nodes' ledgers |

**Exit gate:** two independent operators run nodes and complete a governed cross-org interaction, each enforcing locally, with a jointly reconstructable evidence trail.

---

## 7. Non-functional requirements

- **Latency.** Decision on the hot path: target p99 < 50 ms local (validate under load); expensive checks reserved for consequential actions.
- **Fail-closed, observable.** On broker unavailability, consequential actions are denied; the denial and the outage are both recorded and surfaced. Fail-closed never fails silent.
- **Self-hostable.** Runs on operator-controlled infrastructure; data stays local to each operator. No central mandate, no shared mailbox, no public chain.
- **No metered external dependency on the hot path.**
- **Broker self-security.** Strict isolation of the broker's own credentials from child processes; internal errors/tracebacks withheld from callers (generic error + reference id); log output sanitized against injection; registry/policy validated at startup.
- **Scalability.** Adapters scale independently of the decision core (content conversion is heavy; decisions are light).

---

## 8. Success metrics

**Overall:**
- Coverage: share of in-scope consequential actions passing the gate — target 100%, verified by routing tests.
- Zero agent-held long-lived secrets in governed paths.
- Every allowed action has a signed, replayable record — target 100%.
- No observed case of a child exceeding its parent's effective authority.
- Time-to-audit: any action reconstructable in minutes.

**Per phase:**
- P0: A2A traffic fully enforced; onboarding of a new agent in minutes.
- P1: zero successful indirect-injection escalations in the test set.
- P2: zero phishing/injection reaching a human as an actionable request.
- P3: a governed cross-org interaction with a jointly reconstructable trail.

**Adoption (the killer-app signal):** developers keep the broker installed; escalation precision stays high enough that the human decision surface remains trusted.

---

## 9. Roadmap and gates

| Phase | Scope | Entry gate | Outcome | State |
| --- | --- | --- | --- | --- |
| 0 — Control plane + A2A | Decision core, four-axis grant, delegation, broker, ledger, flight recorder, A2A adapter | Gateway and AIA spec in hand | Every A2A action governed and recorded | Shipped |
| 1 — Web | Defanged ingest, reach, content-as-data, derived-action authorization | P0 stable on real traffic | Agents read/act on the web safely | Shipped; not part of `install.sh`, and off in the A2A gateway until a converter is configured |
| 2 — Email | Sender auth, signed typed intents, capability-scoped inbound, legacy fronting | P0–1 proven; envelope generalized to async | Human off the security boundary | Shipped, standalone only: it runs beside an organization's mail server. It accepts signed typed intents; prose is triaged and never translated, and an escalated intent cannot be completed by email |
| 3 — Federation | Cross-node identity, portable decisions, discovery, reputation | Internal value shown; decision to open | A governable agentic internet | Built, off by default |

Internal-first deliberately de-risks policy, escalation quality, and audit before the open-world discovery problem must be solved. Federation is a decision point, not an automatic next step: it shares and fetches nothing until an operator pins peers or publishes cards ([decision 0001](decisions/0001-adapters-and-federation.md)).

---

## 10. Risks and mitigations

| Risk | Impact | Mitigation |
| --- | --- | --- |
| The gate can be bypassed | One ungoverned path defeats the control plane | Enforce at the boundary for all calls; deny-by-default; coverage tests |
| Latency on the hot path | A slow gate gets disabled | Fast local decision; expensive checks only for consequential actions |
| Runtime context unsolved | Static grants under/over-authorize in novel cases | Ship static grant + delegation first; runtime classification is v2 research |
| Standards churn | Rework as A2A/identity/payment specs move | Adapter pattern isolates bindings; track versions |
| Single point of failure | The broker is critical infrastructure | Self-hostable, redundant, fail-closed-but-observable; signed records survive outages |
| Email bootstrapping | Few counterparties have agents early | Fronting layer handles legacy mail; value compounds |
| Adapter sprawl | Half-built adapters on an unproven core stalls delivery | One adapter at a time, each gated on the prior proving out |
| Federation trust | Open-world discovery invites abuse | Signed cards, local enforcement always, reputation, quarantine unknowns |

---

## 11. Open questions

- Internal hardening first, or straight at a product / proposed standard? (Recommendation: internal-first, product option held open.)
- Which data-classification taxonomy anchors the ceiling axis.
- Final product name.
- Registry-mediated vs fully decentralized discovery for Phase 3.
- First design partner / initial deployment environment.

---

## Appendix A — Core technical contracts

The interfaces that must be pinned before coding. Shared by every adapter.

### A.1 Decision request / response

`POST /v1/decide`

```json
{
  "principal": {
    "agent_class": "research-agent",
    "agent_version": "sha256:…",
    "agent_instance": "nhi_research_20261209_a1b2c3d4",
    "identity": { "scheme": "spiffe|did|agent-card", "subject": "…", "proof": "…" }
  },
  "delegation_chain": [
    { "agent_instance": "nhi_conductor_20261209_0f0f0f0f", "decision_id": "…" }
  ],
  "action": { "capability": "db.write", "verb": "update" },
  "resource": { "id": "orders/4417", "classification": "internal" },
  "context": { "reach": "internal", "requested_at": "2026-12-09T14:00:00Z", "amount": null },
  "surface": "a2a|web|email",
  "mode": "enforce|observe"
}
```

Response:

```json
{
  "decision": "allow|deny|escalate",
  "decision_id": "dcn_01J…",
  "obligations": [ { "type": "inject_credential", "ref": "vault://svid/db-writer", "ttl_s": 300 } ],
  "reason": "within grant | capability not granted | classification exceeds ceiling | out of time window | reach denied | delegation intersection denied | budget exceeded | escalated for human approval | frozen",
  "policy_version": "2026-12-09.3",
  "signature": "ed25519:…"
}
```

- `mode: observe` never returns deny/escalate; it returns allow with a `would_be` field recording the enforce-mode decision, and writes it to the observe corpus.
- Unknown capability or no matching grant → deny (deny by default).

### A.2 Delegation intersection

```
effective(child) = declared(child) ∩ effective(parent)

capability:       set intersection
classification:   min(ceiling_child, ceiling_parent)   # lower ceiling wins
reach:            intersection of reach scopes          # narrower wins
time:             overlap of validity windows           # shorter wins
spend (if used):  min(remaining_budget across the chain)
```

Evaluated at the decision point for every call carrying a non-empty `delegation_chain`. A violation on any axis → deny, with the chain and failing axis recorded.

### A.3 Signed ledger record

Append-only, hash-chained; one record per decision.

```json
{
  "decision_id": "dcn_01J…",
  "prev_hash": "sha256:…",
  "ts": "2026-12-09T14:00:00.123Z",
  "principal": { "agent_class": "…", "agent_version": "…", "agent_instance": "…" },
  "delegation_chain": ["dcn_…"],
  "surface": "a2a|web|email",
  "action": { "capability": "db.write", "verb": "update" },
  "resource": { "id": "orders/4417", "classification": "internal" },
  "decision": "allow",
  "obligations": [ { "type": "inject_credential", "ref": "vault://svid/db-writer" } ],
  "policy_version": "2026-12-09.3",
  "mode": "enforce",
  "human_actor": null,
  "signature": "ed25519:…"
}
```

- `signature` is over the canonical JSON excluding `signature`.
- `prev_hash` chains records so tampering/gaps are detectable; the chain verifies independently.
- Replay = walk records for a principal. Freeze = a recorded policy-state change; subsequent decisions for the principal return deny with reason `frozen`.

### A.4 Credential brokering

On an allow with an `inject_credential` obligation: the broker (not the agent) fetches a short-lived scoped credential from vault (SPIFFE/SVID), injects it at the enforcement boundary, and never returns the raw secret into agent-visible reasoning or logs. TTL bounded; credential single-purpose.

### A.5 Enforcement point (PEP) contract

- The PEP sits at the tool/transport boundary (the adapter), never inside the agent.
- Every consequential call blocks on `/v1/decide` before executing.
- On broker timeout/unavailability: fail closed (deny) for consequential actions; record the denial and the outage.
- The PEP trusts only the control plane's signed decision; it never re-derives authority from the agent's claims.

---

## Appendix B — Adapter contracts

### B.1 A2A adapter (Phase 0)
The gateway is the PEP for agent-to-agent calls. It authenticates the caller, builds the `/v1/decide` request (`surface: a2a`), enforces the decision, applies credential obligations, and records. Reuses the `a2a_envelope` SEC controls (anti-SSRF allowlist, anti-replay nonce, token-bucket) at its edge. No agent-to-agent call may route around it.

### B.2 Web adapter (Phase 1)
Two stages. **Ingest:** fetch within the reach allowlist → convert via `bulletproof-markdown-for-agents` → return clean markdown in a nonced data envelope, injection flagged, as *data*. **Action:** any action the agent derives from the content is submitted to `/v1/decide` (`surface: web`) like any other; instructions found inside content never authorize an action.

### B.3 Email adapter (Phase 2)
Inbound: authenticate the sender (verified identity or untrusted), defang (reuse B.2 ingest), check the signed typed intent against its schema, submit to `/v1/decide` (`surface: email`); unauthenticated mail quarantined/triaged. Translating prose into a typed intent was part of the design and is not built: prose is triaged. Outbound: agent-sent mail carries verifiable identity and is recorded. The envelope's anti-replay/integrity generalized to store-and-forward.

### B.4 Federation layer (Phase 3)
Cross-node identity verification via signed agent cards; a decision signed by one node is verifiable by another; each node always enforces its own policy locally and never accepts another's authority blindly; discovery via published signed cards; unknown/unsigned quarantined; cross-node interactions reconstructable from both ledgers.

---

## Appendix C — Glossary

- **PDP (Policy Decision Point):** the control plane that returns allow/deny/escalate.
- **PEP (Policy Enforcement Point):** the adapter that blocks a call on the PDP's decision and applies it.
- **Principal:** the verified identity triple (class, version, instance) an action is attributed to.
- **Grant:** an agent's authority on the four axes (capability, classification ceiling, reach, time; + spend).
- **Delegation intersection:** effective(child) = declared(child) ∩ effective(parent).
- **Obligation:** a required side-effect of an allow (e.g., inject a brokered credential).
- **Flight recorder:** the ledger surfaced as a live feed + replay + freeze.
