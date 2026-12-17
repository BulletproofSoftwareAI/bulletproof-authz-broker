# bulletproof-authz-broker: System Overview Briefing

## Executive Summary

The **bulletproof-authz-broker** (working name: Agent Authorization Broker or AAB) is the agent authorization control plane for the Bulletproof suite. While identity providers verify an agent's identity, this component provides the authorization layer that decides and enforces what an authenticated agent may do, on whose behalf, and within what bounds, producing a signed, non-repudiable record of every decision. 

Architecturally, the system consists of a single central control plane (Policy Decision Point or PDP) fronted by three specialized adapters—Agent-to-Agent (A2A), Web, and Email—and includes capabilities for multi-node federation. Designed for local execution by default with strict security bounds, it features observe-propose-enforce policy workflows, zero credential exposure to agents, and containerized deployment options using Docker or local Python virtual environments.

---

## Detailed Analysis of Key Themes

### System Purpose and Architecture

The broker addresses the gap between proving an agent's identity and governing its actual behavior in production environments. 

```
                                +-------------------+
                                |   Web Adapter     |
                                |  (Phase 1 PEP)    |
                                +---------+---------+
                                          |
+-------------------+           +---------v---------+           +-------------------+
|    A2A Adapter    | --------> |   Control Plane   | <-------- |   Email Adapter   |
|   (Phase 0 PEP)   |           |    (Phase 0 PDP)  |           |  (Phase 2 PEP)    |
+-------------------+           +---------+---------+           +-------------------+
                                          |
                                +---------v---------+
                                |    Federation     |
                                |  (Phase 3 Node)   |
                                +-------------------+
```

The system architecture decouples enforcement points from decision logic while keeping dependencies distinct:
* **Control Plane (PDP):** Handles authorization decisions, four-axis grant and spend limits, delegation intersection, credential brokering, identity management, and the signed ledger.
* **Adapter Integration:** The `bulletproof-a2a-gateway` decision logic is extracted directly into the PDP. For web ingestion, `bulletproof-markdown-for-agents` remains a standalone dependency used by the web adapter to defang fetched content.

### System Implementation Status and Phases

The codebase implements four phases across distinct locations in the repository:

| Phase | Functional Scope | Source Location |
| :--- | :--- | :--- |
| **0** | **Control Plane:** Decision engine, four-axis grant + spend, delegation intersection, credential broker, signed ledger, identity (SPIFFE / did:key / agent cards), observe $\rightarrow$ propose $\rightarrow$ enforce, flight recorder (feed, replay, freeze), escalations, CLI. | `src/aab/` |
| **0** | **A2A Adapter:** Patch to `bulletproof-a2a-gateway` and the Policy Enforcement Point (PEP) library. | `integrations/a2a-gateway`, `src/aab/pep/` |
| **1** | **Web Adapter:** Authorized, SSRF-checked ingest through `bulletproof-markdown-for-agents`; content-derived actions decided on policy alone. | `src/aab/pep/web.py` |
| **2** | **Email Adapter:** Sender authentication, signed typed intents with store-and-forward anti-replay, legacy triage, governed outbound mail. | `src/aab/mail.py`, `src/aab/pep/email.py` |
| **3** | **Federation:** Published cards, portable decisions, local enforcement under peer ceilings, discovery with quarantine, reputation, cross-node evidence. | `src/aab/federation.py`, `src/aab/peers.py` |

### Core Operational Principles

The system operates according to eight core architectural principles:
1. **Identity is the gate, not telemetry:** Identity forms the core boundary for access decisions.
2. **Enforce at the boundary, never in the agent's reasoning:** Security governance is isolated outside the agent logic.
3. **Deny by default:** Access is prohibited unless explicitly permitted by policy.
4. **The agent never holds the secret:** Credentials are brokered dynamically on allow decisions.
5. **Observe before enforce:** Policies are proposed based on observed real-world activity.
6. **Fast or bypassed:** Latency and developer experience are critical operational requirements.
7. **One gate, three faces:** A2A, web, and email interfaces funnel into the identical decision engine and evidence trail.
8. **Local by default, federated by choice:** Multi-node operations require explicit activation.

---

## Installation, Configuration, and Lifecycle Operations

### Containerized Deployment (`install.sh`)

Standard installation relies on Docker (with its compose plugin) and `curl`. Executing `sh install.sh` performs the following automated steps:

```bash
git clone https://github.com/BulletproofSoftwareAI/bulletproof-authz-broker.git
cd bulletproof-authz-broker
sh install.sh
```

1. **Image Acquisition & Verification:** Attempts to pull the release image `ghcr.io/bulletproofsoftwareai/bulletproof-authz-broker:<version>`. Pulled release images run only after `cosign verify` confirms signature by the repository's release workflow.
   * If `cosign` is missing, installation halts.
   * Passing `--build` bypasses `cosign` and builds directly from checkout.
   * Setting `AAB_SKIP_VERIFY=1` runs pulled images unchecked.
2. **Node Initialization:** Starts the broker on `http://127.0.0.1:8440` and polls `/health`. On first launch, the container generates:
   * An Ed25519 node key.
   * A starter policy placing every agent class in observe mode.
   * Tokens for `pep`, `operator`, and `approver` roles (shown once on stdout, or written to a `0600` permissions file via `--tokens-out FILE`). Only token hashes are stored.
3. **Runtime Container Security:** `compose.yaml` deploys a single non-root container with a read-only root filesystem, zero capabilities, bound strictly to loopback (`127.0.0.1`), attached to named volume `authz-broker_aab-data`.

### Lifecycle Management Commands

| Command | Operational Behavior | Data & Configuration Effect |
| :--- | :--- | :--- |
| `sh install.sh` | Standard installation / Re-run | Preserves node key, tokens, and ledger; upgrades image in place. |
| `sh install.sh --uninstall` | Removal | Deletes container and network; preserves data volume `authz-broker_aab-data`. |
| `sh install.sh --uninstall --purge` | Complete Purge | Deletes container, network, data volume, image, and install files. |

### Environment Variables

Environment settings are written to `$AAB_HOME/.env` (defaulting `AAB_HOME` to `~/authz-broker`):
* `AAB_HOME`: Storage directory (default: `~/authz-broker`).
* `AAB_PORT`: Service port (default: `8440`).
* `AAB_BIND`: Network binding (default: `127.0.0.1`).
* `AAB_PROJECT`: Fixed project identifier. Re-runs naming a different project for the same `AAB_HOME` are refused.
* `AAB_IMAGE`: Target container image reference.
* `AAB_SKIP_VERIFY`: Disables image signature verification when set to `1`.

### Source Quick Start (Non-Docker)

For environments without Docker, setup and node initialization occur via Python 3.12:

```bash
python3.12 -m venv .venv
.venv/bin/pip install --require-hashes -r requirements-dev.txt
.venv/bin/pip install --no-deps -e .
.venv/bin/aab init node
```

### Validation and Testing

* **Unit/Integration Tests:** Executed via `.venv/bin/python -m pytest -q`.
* **Gateway End-to-End Test:** Triggered when environment variable `AAB_GATEWAY_CHECKOUT` points to a local checkout of `bulletproof-a2a-gateway`.
* **CI Smoke Test:** CI executes `scripts/install_smoke.sh` (job `install-standalone`) on a clean runner to verify installation, a `/v1/decide` call, re-run upgrade, uninstallation, re-installation, and purging.

---

## Deployment Scope and Limits

What is available in the codebase differs from what is deployed automatically:

* **Deployed by Default:** `install.sh` deploys the control plane. The broader suite deploys the control plane alongside the A2A gateway.
* **Web Adapter Scope:** Present in `src/aab/pep/web.py`, but wired into the installer at a later stage under a separate plan once a named agent runtime reads the web through it.
* **Email Adapter Scope:** Located in `src/aab/mail.py` and `src/aab/pep/email.py`. Designed to run beside an organization's Mail Transfer Agent (MTA). Because the suite does not ship an MTA, the email adapter is documented exclusively for standalone use.
* **Federation Scope:** Located in `src/aab/federation.py` and `src/aab/peers.py`. Built but inert by default while no peer nodes are pinned and no cards are published. Opening federation requires an explicit decision (governed by decision 0001).

---

## Important Quotes with Context

* **On Functional Scope:**
  > "decides and enforces what an authenticated agent may do, on whose behalf, within what bounds, with a signed, non-repudiable record of every decision."
  
  *Context:* Located in the top section of the README, establishing that AAB goes beyond authentication to handle multi-axis runtime enforcement and auditing.

* **On Identity vs. Authorization Boundaries:**
  > "Identity providers prove who an agent is. This component is the missing layer that enforces what it may do under policy — the thing that lets a team safely put autonomous agents into production."
  
  *Context:* Located under the main header, highlighting the separation of concerns between external identity providers and internal policy enforcement.

* **On Credential Security:**
  > "The agent never holds the secret — credentials are brokered on allow."
  
  *Context:* Expressed as Core Principle 4, defining how secret credentials are managed during successful authorization decisions.

* **On Federation Default Behavior:**
  > "Local by default, federated by choice."
  
  *Context:* Expressed as Core Principle 8, reflecting why Phase 3 federation mechanisms remain disabled/inert out of the box.

---

## Actionable Insights

1. **Secure Token Output on First Install:** Because API tokens (`pep`, `operator`, `approver`) are displayed only once upon initial setup and stored strictly as hashes, automated deployments should pass `--tokens-out FILE` to write tokens directly to a restricted `0600` file.
2. **Maintain Verification Requirements:** In production pipelines using container builds, ensure `cosign` is installed prior to running `install.sh` so that release image digests are verified against the repository's release workflow signature.
3. **Safe In-Place Upgrades:** To update an active node without losing existing keys, policy configs, or ledger data, re-run `sh install.sh`. Avoid using `--purge` unless a complete node teardown is intended.
4. **Standalone Integration Requirements:**
   * Refer to `docs/OPERATIONS.md` immediately following initial agent class enrollment.
   * Refer to `docs/ARCHITECTURE.md` for low-level system design.
   * Refer to `examples/policy.yaml` when constructing policies across all operational sections.
   * Refer to `docs/PRD.md` for full product specifications, user journeys, acceptance criteria, non-functional requirements, and technical contracts.