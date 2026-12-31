# bulletproof-authz-broker

The agent authorization control plane for the Bulletproof suite — it decides and enforces **what an authenticated agent may do**, on whose behalf, within what bounds, with a signed, non-repudiable record of every decision.

![bulletproof-authz-broker — overview](docs/media/infographic.png)

> 📺 **Media:** a generated slide deck, explainer video, and briefing document live in
> [`media/`](media/). The picture above, the deck and the briefing describe 0.5.0; the video is
> an older one.

Identity providers prove *who* an agent is. This component is the missing layer that enforces *what it may do* under policy — the thing that lets a team safely put autonomous agents into production.

## Shape

One control plane, adapters in front of it:

- **Control plane (PDP)** — decision, delegation intersection, credential broker, signed ledger. *(Phase 0)*
- **A2A adapter** — `bulletproof-a2a-gateway`, refactored to call the control plane. *(Phase 0)*
- **Web adapter** — governs actions on fetched content; uses `bulletproof-markdown-for-agents` to defang ingest. *(Phase 1)*
- **Email adapter** — fronts and governs inbound/outbound mail; takes the human off the security boundary. Runs beside an organization's mail server, never in the suite. *(Phase 2)*
- **Federation** — independent operators each run a node and interoperate under a shared trust fabric. Built, inert by default, and a decision point before it is opened. *(Phase 3)*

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

## Status

All four phases are implemented in this repository:

| Phase | What | Where |
| --- | --- | --- |
| 0 | Control plane: decide, four-axis grant + spend, delegation intersection, credential broker, signed ledger, identity (SPIFFE / did:key / agent cards), observe → propose → enforce, flight recorder (feed, replay, freeze), escalations, CLI | `src/aab/` |
| 0 | A2A adapter: part of `bulletproof-a2a-gateway` since 1.2.17 (on when `AAB_URL` is set), plus the PEP library | [`integrations/a2a-gateway`](integrations/a2a-gateway/README.md), `src/aab/pep/` |
| 1 | Web adapter: authorized, SSRF-checked ingest through `bulletproof-markdown-for-agents`; content-derived actions decided on policy alone | `src/aab/pep/web.py` |
| 2 | Email adapter: sender authentication, signed typed intents with store-and-forward anti-replay, legacy triage, governed outbound | `src/aab/mail.py`, `src/aab/pep/email.py` |
| 3 | Federation: published cards, portable decisions, local enforcement under peer ceilings, discovery with quarantine, reputation, cross-node evidence | `src/aab/federation.py`, `src/aab/peers.py` |

What a deployment gets is narrower than what is built. `install.sh` deploys the control
plane; the suite deploys it with the A2A gateway. The web adapter is not part of `install.sh`: its
consumer is `bulletproof-a2a-gateway` 1.4.0 and later (`POST /api/v1/web/read`), and suite v1.0.7 is
the first to run that route with the converter. The email
adapter runs beside an organization's mail server (MTA), which the suite does not ship,
so it is documented for standalone use only ([EMAIL-ADAPTER.md](docs/EMAIL-ADAPTER.md)). Federation is inert while no peers are pinned and
nothing is published (the default), and opening it is a separate decision. See
[decision 0001](docs/decisions/0001-adapters-and-federation.md).

## Install

One command, with Docker (and its compose plugin) and curl. No other Bulletproof tool is needed:

```bash
git clone https://github.com/BulletproofSoftwareAI/bulletproof-authz-broker.git
cd bulletproof-authz-broker
sh install.sh
```

It tries to pull this version's release image,
`ghcr.io/bulletproofsoftwareai/bulletproof-authz-broker:<version>`. When it can't be
pulled, it builds the image from the checkout instead;
`--build` always builds. A pulled release image runs only after `cosign verify` shows this
repository's release workflow signed its digest, and the broker then runs that exact digest;
without [cosign](https://docs.sigstore.dev/cosign/system_config/installation/) the install
stops and says so (`--build` needs no cosign, and `AAB_SKIP_VERIFY=1` runs the image
unchecked). It then starts the broker on `http://127.0.0.1:8440` and waits
until `/health` answers. On the first start the container creates the node itself: its
Ed25519 key, a starter policy with every agent in observe mode, and the `pep`, `operator` and
`approver` tokens. The tokens are shown once (or written to a 0600 file with
`--tokens-out FILE`); only their hashes are kept. No credential is passed on a command line.

| | |
| --- | --- |
| Re-run `sh install.sh` | Safe: keeps the node, its tokens and its ledger; upgrades the image in place |
| `sh install.sh --uninstall` | Removes the container and network; keeps the data volume, so a re-install brings the same node back |
| `sh install.sh --uninstall --purge` | Also deletes the data volume (node key, tokens, ledger), the image and the install files |
| Settings | `AAB_HOME` (default `~/authz-broker`), `AAB_PORT` (8440), `AAB_BIND` (127.0.0.1), `AAB_PROJECT`, `AAB_IMAGE`, `AAB_SKIP_VERIFY`. All but the last are written to `$AAB_HOME/.env` for plain `docker compose` use there. A re-run reads back the port, address and project, but picks the image afresh so that it upgrades. The project is fixed once installed: a run naming another `AAB_PROJECT` for the same `AAB_HOME` is refused, and so is an uninstall when `.env` does not record the project |

What it runs is [`compose.yaml`](compose.yaml): one non-root container with a read-only root
filesystem, no capabilities, published on loopback only, and one named volume
(`authz-broker_aab-data`) holding the node key, policy, tokens and ledger. Then enroll your
first agent class, as `install.sh` prints at the end, and see
[`docs/OPERATIONS.md`](docs/OPERATIONS.md). CI's `install-standalone` job runs
[`scripts/install_smoke.sh`](scripts/install_smoke.sh) on a clean runner with no other tool:
install, a `/v1/decide` call, re-run, uninstall, reinstall and purge.

The broker has a web console at `http://127.0.0.1:8440/console/`; sign in with an `operator`,
`approver` or `auditor` token ([Console](docs/OPERATIONS.md#console)).

## Quick start (from source, without Docker)

```bash
python3.12 -m venv .venv
.venv/bin/pip install --require-hashes -r requirements-dev.txt
.venv/bin/pip install --no-deps -e .
.venv/bin/aab init node        # node key, starter policy, API tokens
```

Then follow [`docs/OPERATIONS.md`](docs/OPERATIONS.md). How it works: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).
A policy using every section: [`examples/policy.yaml`](examples/policy.yaml).

## Tests

```bash
.venv/bin/python -m pytest -q
```

The end-to-end test against the real gateway runs when `AAB_GATEWAY_CHECKOUT`
points at a checkout of `bulletproof-a2a-gateway` (see the integration README).

## Spec

The full product specification — all phases (0–3), user journeys, features with acceptance criteria, non-functional requirements, roadmap, and technical-contract appendices — is in [`docs/PRD.md`](docs/PRD.md).

Working name: Agent Authorization Broker (AAB). Final name TBD.
