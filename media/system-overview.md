# Briefing Document: bulletproof-authz-broker 0.5.0

This document describes bulletproof-authz-broker 0.5.0, released 2026-12-20, public at github.com/BulletproofSoftwareAI/bulletproof-authz-broker, open for anyone to install.

## What it is

The broker decides, and helps enforce, what an authenticated AI agent may do. An enforcement point (a gateway, a web proxy, a mail filter) asks it before an agent acts. The answer is allow, deny or escalate, it is signed, and it is written to a ledger that can be checked later.

Four principles:

- Deny by default. What no grant allows is refused.
- The agent never holds the secret. A credential goes to the enforcement point only.
- Observe before enforce. A new agent class starts in observe mode, where the broker records what it would have refused.
- Enforce at the boundary, not inside the agent.

## How a decision is made

1. **Authenticate.** The agent's identity is verified: SPIFFE, a `did:key` or a signed agent card.
2. **Bind.** That identity must belong to the agent class in the policy. An instance name belongs to the identity that first used it. A frozen class or instance stops here.
3. **Intent (email only).** A signed intent must match the request exactly and works once.
4. **Chain.** If the agent acts for another agent, every delegation link must be a recorded, fresh allow.
5. **Authorize.** The agent's own grant and the grant of every agent above it are checked on capability, data classification, reach and time, and on spend. One failure denies. Authority is never larger than the smallest grant in the chain.
6. **Approvals.** Some requests need a person. An approval is valid for that exact request, once.
7. **Mode.** In observe mode a refusal by policy becomes an allow, and the record says what would have happened. A failed identity, binding, intent or chain check, or a freeze, denies in every mode.
8. **Record and respond.** The decision goes into the ledger, and the signed answer goes back.

## Parts

- **Credential broker.** An allow can carry a one-time credential reference. The enforcement point redeems it, the broker fetches a short-lived secret from Vault, and the ledger keeps only the reference.
- **Signed ledger.** Each record carries the hash of the one before it and an Ed25519 signature by the node. `aab verify-ledger` checks every signature and the chain.
- **Observe, propose, enforce.** `aab propose <class>` builds the smallest grant that would have allowed what was observed. A person reviews it, and applying it turns on enforcement.
- **Freeze and replay.** An operator, or AgentXDR with a responder token, can freeze a class or one instance. Recorded decisions can be replayed.
- **Console.** Under `http://127.0.0.1:8440/console/`, with a token. It shows what that token's roles allow.

## Adapters

| Surface | State |
|---|---|
| A2A | Part of the suite, with bulletproof-a2a-gateway |
| Web | Built; not part of `install.sh`, and off in bulletproof-a2a-gateway until a converter is configured |
| Email | Built; runs on its own beside a mail server, not in the suite. Accepts signed typed intents; prose is triaged, never translated |
| Federation between nodes | Built; shares and fetches nothing until peers are pinned or cards are published |

## Roles

`pep` for enforcement points, `attest_x509` for an enforcement point that checks client certificates itself, `operator`, `approver`, `auditor` (read only) and `responder` (freezes, and lifts only its own freezes). Tokens can expire and can be revoked at once. Only their hashes are stored.

A person's destructive change needs a step-up: their own token again and a typed reason. That covers unfreeze, releasing an instance name, revoking a token and applying a proposed grant from the console. Freezing never needs one.

## What is new since 0.3

- **0.5.0:** the console can run behind a front door under its own path; an `auditor` token gives a console that can change nothing; stricter checks on writes that come from another site; every answer is marked as not to be cached.
- **0.4.0:** instance names are tied to the identity that first used them; the `responder` role; one identity binding belongs to one class only.

Both versions refuse some things the version before accepted. Read the upgrade notes in the changelog first. Behind a proxy that ends TLS or rewrites the host name, set `AAB_CONSOLE_ORIGINS`.

## Install

```
git clone https://github.com/BulletproofSoftwareAI/bulletproof-authz-broker
cd bulletproof-authz-broker
sh install.sh
```

By default the installer pulls the release image and runs it only after `cosign verify` succeeds, so cosign is needed. `AAB_SKIP_VERIFY=1` turns the check off, and an image you name yourself with `AAB_IMAGE` is not checked. `--build` builds the image on your computer instead; the installer also does that when it cannot pull the image and has no copy of it. The node listens on `127.0.0.1:8440`. It is one container that does not run as root, with a read-only file system and one volume. The starter policy has every agent in observe mode. The first tokens are shown once.

`--uninstall` removes the container and keeps the data. `--purge` deletes the data too.

## Known limits

- The broker stops only what passes an enforcement point. An action that goes round every enforcement point is not seen.
- In observe mode, which is how every class starts, policy refusals are recorded and not enforced.
- An instance name is chosen by the agent, and the first identity to use it owns it. Use names that cannot be guessed. An operator can release a name.
- The suite uses the web adapter through bulletproof-a2a-gateway; `install.sh` of this repository does not set it up. The email adapter is not part of a suite installation.
