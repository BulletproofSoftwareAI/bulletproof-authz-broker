# Architecture

How the code implements [`PRD.md`](PRD.md). One control plane (the PDP) and
enforcement points (PEPs) in front of it, all writing to one signed ledger.

```
 agent ──► PEP (A2A gateway · web adapter · email adapter) ──► POST /v1/decide ──► PDP
                     ▲                                                              │
                     └──────── signed decision + obligations ◄──────────────────────┤
                                                                                    ▼
                                                     signed, hash-chained ledger (SQLite)
                                                     feed · replay · freeze · SIEM
```

## Modules

| Module | Role |
| --- | --- |
| `aab.engine` | The decision lifecycle (`ControlPlane.decide`), freeze, escalations, policy activation |
| `aab.policy` | The single versioned policy file: strict validation at load and reload |
| `aab.grant` | Grant algebra: capability/verb patterns, classification ceiling, reach, time windows, budget; intersection |
| `aab.identity` | Identity consumption: SPIFFE JWT-/X.509-SVID, `did:key` with proof of possession, signed agent cards |
| `aab.ledger` | Signed, hash-chained records; spend; escalations; nonces; verification |
| `aab.broker` | Credential broker: obligations redeemed once, by the PEP that got the decision |
| `aab.server` | HTTP API (FastAPI) and roles |
| `aab.observe` | Observe → propose → enforce |
| `aab.mail` | Email policy: typed intent schemas and adapter settings |
| `aab.peers`, `aab.federation`, `aab.cards` | Peers, portable decisions, published cards, discovery, reputation, cross-node evidence |
| `aab.pep.client` | PEP library: verify the signed decision, fail closed, journal outages |
| `aab.pep.a2a`, `aab.pep.web`, `aab.pep.email` | The adapters' shared code |
| `aab.cli` | `aab` command |

## The decision lifecycle

`ControlPlane.decide` runs the same steps for every surface:

1. **Authenticate.** The principal's identity is verified (`aab.identity`). The
   proof may bind to the request (`request_digest`). Failure is a *hard* deny.
2. **Bind.** The verified identity must be one of the agent class's
   `identities` in policy, the card (if any) must attest the same class and
   version, and pinned `versions` must match. The `agent_instance` name must
   belong to this identity: its first use that gets this far ties the name to
   the identity's subject in the ledger database's `instance_owners` table,
   and any other identity naming it, in any class, is denied (`agent_instance
   is bound to another identity`). Those denials name someone else's
   instance, so views file the instance under `unverified:<name>`; the class
   claim held, so the class keeps them (a detector sees a bound key probing
   other names). A key rotated out of policy no longer holds its names: the
   next bound key to use one takes it. This is judged by the owner's subject
   against the policy active at the claim: a subject listed in some class is
   current, and a `did:key` is also current while any card issuer is trusted
   (it may be bound through a card, which policy cannot show), so a rotated
   card key keeps its names until a release frees them. Names may not start
   with `unverified:`, in requests or as freeze and release targets.
   A frozen class or instance is denied here. Hard.

   Policy load refuses one identity binding listed under two agent classes
   (`card-issuer:` bindings excepted, since each card attests one class), and
   a key bound by name to one class is refused when it presents a card for
   another. A key bound only through card issuers can still hold cards for
   several classes; each card is checked, but a class freeze then contains
   that key only under that class.

   The instance name is still chosen by the agent, so ownership is
   first-come: any bound identity can take a name before its intended owner
   uses it. Per-invocation instance ids should be unpredictable (a random
   UUID, say). An operator frees a name taken by the wrong agent with `POST
   /v1/instances/release` (a signed control record); its next verified use
   owns it, or, with `owner` (an identity subject), it goes straight to that
   identity so the squatter cannot take it back; an `owner` the current policy
   does not bind is refused (422), so a typo cannot hand the name back. The
   release does not check that the name was ever used. The claim is made at this step, so a call later denied (intent,
   chain or grant) has still claimed its name. The table keeps one row per
   name ever used and is never pruned, so it grows with the number of distinct
   instance names. It is derived state, outside the signed chain: a ledger
   written before it existed, or copied to a fresh database, is read once at
   start-up to rebuild it (claims and releases in ledger order, each claim
   keeping its record's time). The rebuild judges every past claim against the
   current policy, not the policy of its day, so after a key was rotated out
   and back in it can name a different owner than the live table had.
3. **Intent (email only).** A signed intent must be exactly the request, and
   its `jti` is spent once (see Email below). Hard.
4. **Chain.** Each delegation link must be a recorded allow of a delegation
   capability (`delegation.capabilities`) to exactly the next hop, under the
   same chain prefix, fresh (`delegation.max_age_s`), with no ancestor frozen.
   A remote link carries the peer's signed decision; the peer's `ceiling`
   joins the chain in place of the remote agent's grant. Hard.
5. **Authorize.** The agent's own grant, then every ancestor's, on every
   axis: capability/verb, classification ceiling, reach, time, spend. Any
   failure denies; escalation rules (`escalate.capabilities`,
   `escalate.above_amount`, `tainted_escalate`) produce *escalate*.
6. **Approvals.** An escalate with `context.approval_id` is allowed if that
   approval is `approved`, unexpired, unused, and for this exact request
   (fingerprint). It is used once; the human actor is recorded.
7. **Mode.** In observe mode a *soft* outcome becomes allow, with `would_be`
   recording the real outcome. Hard outcomes deny in every mode.
8. **Record.** The decision, its reason, failed axis/link, policy version,
   mode, human actor and spend are appended to the ledger in one transaction.
   Credential obligations are registered with the broker.
9. **Respond.** The response is signed with the node key and echoes what was
   decided (principal, subject, chain, action, resource, surface, request
   digest, issued/expiry, node id) so any PEP, in any language, can check it is
   for the call it is about to make, and any node can verify it later.

### Grant intersection (F0.3)

A child's authority is evaluated pointwise against every grant in its chain;
nothing is "inherited". Capabilities intersect pattern-wise, ceilings take the
minimum, reach intersects (with `*.` wildcards), time windows intersect, and
spend needs a budget at *every* link: no budget is no authority to spend.
Spend is tracked per class and charged to every link of the chain.

### Decision response

```json
{
  "decision": "allow | deny | escalate", "decision_id": "dcn_…", "reason": "…",
  "obligations": [{"type": "inject_credential", "credential_id": "…", "inject": "authorization_bearer", "ref": "vault://…", "ttl_s": 300}],
  "policy_version": "…", "mode": "enforce | observe", "would_be": null, "failed_axis": null, "escalation_id": null,
  "principal": {"agent_class": "…", "agent_instance": "…"}, "subject": "<identity subject>",
  "delegation_chain": ["dcn_…"], "action": {…}, "resource": {…}, "surface": "a2a | web | email",
  "request_digest": "sha256:…", "issued_at": "…", "expires_at": "…", "node_id": "did:key:…",
  "signature": "ed25519:…"
}
```

The signature covers the canonical JSON (sorted keys, compact, UTF-8, no
floats) of every other field.

## Ledger (F0.5)

Each record is canonical JSON with `seq`, `kind` (`decision`, `control`,
`observation`), `prev_hash` (SHA-256 of the previous full record) and an
Ed25519 signature by the node key. SQLite triggers refuse UPDATE and DELETE.
`aab verify-ledger` and `GET /v1/ledger/verify` check every signature and the
chain. Freeze state and spend totals are rebuilt from the ledger at start, so
the ledger is the source of truth. Records go to the SIEM (`AAB_SIEM_URL`) from
a bounded background queue; the SIEM never blocks a decision.

## Credential broker (F0.4)

An allow whose capability matches an agent's `credentials` entry carries an
`inject_credential` obligation with a one-time `credential_id`. The PEP that
received the decision redeems it at `/v1/credentials/redeem` before the
decision expires; the broker fetches a short-lived secret from Vault
(`vault://` read, or `vault+post://` to mint with a TTL) and returns it to the
PEP only, `Cache-Control: no-store`. The agent never sees it, and it is never
logged or recorded (the ledger keeps only the `ref`). `dev://` credentials
exist for development and are refused unless `AAB_ALLOW_DEV_CREDENTIALS=1`.

## Observe → propose → enforce (F0.9)

New classes start in `observe`. `aab propose <class>` (or
`GET /v1/policy/propose`) builds the smallest grant that would have allowed
the observed soft-denied activity (identity, binding, chain and frozen denials
are never turned into grants), and `--apply` merges it into the existing grant
(capabilities and reach are unions, the higher ceiling wins; time windows,
escalation rules and an existing budget are kept), sets `enforce` and bumps
`policy_version`, then reloads. The proposal carries the digest of that merged
result, and apply refuses if what it would write differs from what was reviewed. A reload that fails validation keeps the
previous policy.

## PEP library and adapters

`aab.pep.client.PepClient` is what every PEP uses: it pins the node key,
verifies the signature, the request digest and expiry, and that every
obligation is one this PEP can fulfil. Anything else is a deny. When the PDP
is unreachable a consequential call is denied; a call the PEP marks
non-consequential proceeds (PRD §7 requires fail-closed for consequential
actions); both are journaled and the outage is reported on recovery.

### A2A (Phase 0)

Part of `bulletproof-a2a-gateway` since 1.2.17; the reviewed change is kept in
[`integrations/a2a-gateway`](../integrations/a2a-gateway/README.md).

### Web (Phase 1)

`aab.pep.web.WebAdapter`:

- `read(url)` asks for `web.read:get` with reach `web:<host>`, then runs a
  local anti-SSRF check (scheme, credentials, port, and every resolved address
  public). It fetches through `bulletproof-markdown-for-agents` (`GET
  /md?url=`), which converts, defangs, scans for injection and wraps the page
  in a nonced `<untrusted-web-content id="…">` envelope. The adapter verifies
  the envelope is intact (one open tag, a matching close tag at the very end,
  no fence token inside) and refuses unframed content. Converter blocks are
  refused. Every outcome is recorded.
- `act(...)` submits any action derived from content with `derived_from` and
  `tainted: true`. Authority comes only from the agent's grant (F1.3), and
  capabilities in `tainted_escalate` go to a human even when granted.

The test suite includes a 25-payload injection corpus run by a deliberately
naive agent that obeys every instruction it reads: none of those actions is
allowed.

### Email (Phase 2)

`aab.pep.email.EmailAdapter`, behind the organization's MTA.

**Typed intents (F2.2, F2.3, F2.5).** A counterparty's agent sends an intent
as a MIME part `application/vnd.aab.intent+jws`: an EdDSA JWS signed by its
`did:key`, carrying `intent {type, params}`, a `jti`, and a `msg` binding
(from, to, Message-ID, optional body SHA-256). The adapter verifies the
signature and binding, maps the intent to a request with the policy's intent
schema, and asks the PDP. The PDP:

- accepts the longer lifetime store-and-forward needs (up to
  `email.replay_window_s`) **only** for a signed intent on the email surface;
- re-derives the action, resource, reach and amount from the signed claims and
  the policy schema, and denies any request that differs, so a PEP cannot turn
  "pay invoice 7, 40 EUR" into anything else;
- spends the `jti` once in the ledger (replay is denied, across restarts);
- then authorizes the sender's agent on all axes like any other request, so
  budgets and escalation thresholds apply.

A mail-borne token is visible to every relay, so the identity verifier refuses
one as a proof anywhere else: a seal or intent cannot be replayed as a proof on
the A2A or web surfaces.

**Legacy mail (F2.1, F2.4).** Everything else becomes a `TriageItem`, which is
never actionable. The sender is authenticated from `Authentication-Results`
with a trusted authserv-id (aligned DMARC pass, or aligned DKIM pass).
Unauthenticated mail, and display-name impersonation, is quarantined, with
`suspected_phishing` when it asks for money or credentials. Authenticated
mail is routed to the sender's queue. A person sees a defanged, enveloped
excerpt (no hidden characters, no live links), flags and guidance, never an
ask. Prose is never parsed into an action.

**Outbound (F2.6).** `compose(...)` asks for `email.send:send` on
`mailto:<to>` with reach `email:<domain>`. If allowed, it builds the message
with the agent's seal (a signed JWS binding from, to, Message-ID and the body
digest; with an intent when one is given) and the PDP's signed decision
attached, and records it. Delivery stays with the MTA.

### Federation (Phase 3)

Nodes pin each other in `federation.peers` by `node_id` (the did:key of the
node's signing key), with a `ceiling` grant and a `trust` weight.

- **Cross-node identity (F3.1).** A node publishes signed cards for the agents
  in `federation.publish`. A peer trusts those cards as agent-card identity,
  bound to a local class with `card-issuer:<node_id>`, and always capped by its
  ceiling for that node.
- **Portable decisions (F3.2).** Any decision verifies against the issuing
  node's pinned key (`verify_portable_decision`, `POST /v1/decisions/verify`).
- **Local enforcement (F3.3).** A remote delegation link contributes the
  peer's *ceiling*, never the remote agent's grant. The local grant still
  authorizes. A peer's allow is evidence, never authority.
- **Discovery (F3.4).** `POST /v1/federation/discover` fetches each peer's
  `/.well-known/aab-node.json`. The document must be signed by the pinned node,
  and each card must be issued by that node. Unknown nodes, unsigned or
  tampered documents, foreign or expired cards are quarantined and recorded.
- **Reputation.** A peer posts a signed report (`/v1/federation/reports`)
  backed by one of its own signed decisions about the subject. A decision can
  be reported once. Reports are weighted by the peer's `trust` and capped per
  reporter per day. Scores are a Beta(1,1) posterior and rebuild from the
  ledger. Below `federation.min_reputation`, the PDP denies engagement with a
  federated subject (card identity or remote delegator).
- **Cross-node evidence (F3.5).** `aab export` on each node and
  `aab reconstruct DECISION --trail NODE=export.jsonl …` verify each ledger
  against its node key, then join the interaction across nodes by delegation
  links, naming any referenced decision that is missing.

## API

Public: `GET /health`, `GET /.well-known/aab-node.json`, `POST /v1/decisions/verify`,
`GET /v1/federation/cards`, `POST /v1/federation/reports` (signature-verified).

| Role | Endpoints |
| --- | --- |
| any role | `GET /v1/whoami` |
| `operator`, `approver`, `auditor` | `POST /v1/console/signin`, `POST /v1/console/signout` (signed `aab.console.*` control records); a token with none of these roles is refused sign-in with 403 naming its machine role |
| `pep` | `POST /v1/decide`, `/v1/credentials/redeem`, `/v1/observations`, `/v1/outages`; `GET /v1/federation/reputation`, `/v1/federation/directory` |
| `attest_x509` | (with `pep`) may present X.509-SVIDs it verified over mTLS |
| `operator` | `POST /v1/freeze`, `POST /v1/unfreeze` (step-up), `POST /v1/instances/release` (step-up), `POST /v1/tokens/{name}/revoke` (step-up), `POST /v1/policy/reload`, `GET /v1/policy/propose`, feed/replay/records/ledger verify, `POST /v1/federation/discover`, federation quarantine; `GET /v1/policy`, `/v1/stats`, `/v1/spend`, `/v1/freezes`, `/v1/peps`, `/v1/tokens`, `/v1/ledger/export`; with `AAB_ADMIN_WRITES=1`, `POST /v1/agents`, `POST /v1/policy/propose/apply` (step-up) and `POST /v1/tokens/reload` |
| `auditor` | feed, `GET /v1/feed/stream` (SSE), replay, records, ledger verify, federation quarantine; `GET /v1/policy`, `/v1/stats`, `/v1/spend`, `/v1/freezes`, `/v1/peps`, `/v1/tokens`, `/v1/ledger/export` |
| `approver` | `GET /v1/escalations[/{id}]`, `POST …/approve`, `POST …/reject` |
| `responder` | `POST /v1/freeze`; `POST /v1/unfreeze` only for a freeze a responder made (403 otherwise); no step-up (a machine contract), for a token holding `responder` alone; a token that also holds `operator` acts as an operator and steps up to unfreeze (403 `step-up required: … a machine caller such as AgentXDR must use a responder-only token …` without one) |

**Step-up.** A person's destructive change (the routes marked step-up above) carries
`"step_up": {"token": "<the caller's own token, re-entered>", "reason": "<typed reason>"}` in
its JSON body, checked on that request by one helper (`check_step_up` in `server.py`): the
re-entered token must hash to the same stored entry as the `Authorization` bearer (constant
time; any other token, valid or not, is refused) and the reason must be 8 to 500 characters
after trimming. No `step_up`: 403 with a detail starting `step-up required`; a wrong token or bad
reason: 403 starting `step-up refused`. The reason goes into the signed control record with
`"step_up": true`; the re-entered token is never stored or logged. A `reason` field sent
alongside must match it (422 otherwise). An unfreeze by a token holding `operator` without
`step_up` gets a detail that also says a machine caller such as AgentXDR must use a
responder-only token.

**Token lifecycle.** Tokens are minted only on the host (`aab token create`, optional
`--expires`), each entry optionally carrying `expires_at` (RFC 3339 UTC). An expired token answers
401 `token expired at …`. `POST /v1/tokens/{name}/revoke` appends an `aab.token.revoke` control
record naming the token, the actor, the reason and a fingerprint (a domain-separated SHA-256 of the
token's stored hash, never the hash itself); the node replays these records at start, so a
revocation survives a restart without the tokens file being writable, and a revoked token answers
401 `token revoked`. A token minted again under the same name has a new hash and works. Revoke is
an emergency action, so it is not behind `AAB_ADMIN_WRITES`; a token may revoke itself.
Responses that outlive their request re-check the caller's token (`caller_ended` in `server.py`:
same name and stored hash still in the loaded set, not revoked, not expired, still holding a
reading role): `GET /v1/feed/stream` before every batch and at least every 0.5 s while idle,
ending with `event: end` and `data: {"reason": …}`; `GET /v1/ledger/export` every 1000 records
and at least every 0.5 s, ending with a last line `{"export_aborted": …}` that is not a record.
`POST /v1/tokens/reload` re-reads `AAB_TOKENS_FILE` and swaps the set only after recording an
`aab.tokens.reload` control record (added, removed and changed names, and the count); a reload that
changes nothing records nothing, keeps the current set and answers `"unchanged": true`,
`"recorded": null`. A file that does not parse, fails validation (`TokenStore.load` turns a value
YAML cannot build, or a wrongly typed field, into `AuthConfigError` without quoting the file) or
lists no tokens is refused (422) and the current set stays; `aab serve` refuses it at start with
one line. Token names may not contain `/`, control characters, or leading or trailing whitespace
(`token_name_problem` in `auth.py`, checked at load and by `aab token create`).
`GET /v1/tokens` returns names, roles, `machine`, `expires_at`, `expired`, `revoked` (with
`revoked_at`, `revoked_by`), `last_used_at` (kept in memory since the node started), each
responder token's current `freezes`, and the node's `admin_writes` and `reloadable`; never a
hash or part of one.

The console is static files served at `/console` (no token needed to load them; every data call
it makes carries the signed-in token). Its responses carry a `default-src 'self'` CSP with no
inline script or style. Writes a browser marks as cross-site (`Sec-Fetch-Site`, or `Origin` against `Host`) are refused before authentication. The admin writes edit the policy file, so they are off by default: with
them off, the file can stay read-only to the service and changes go through the CLI. When on,
each write validates the new policy, replaces the file atomically, activates it (a control
record names the caller), and restores the previous file if activation fails.

Internal errors return `{"detail": "internal error", "reference": "…"}`; the
detail stays in the PDP log, which is sanitized against log injection.
Validation errors name the field and rule and never echo the input.

## Design decisions that go beyond the PRD's text

- **Hard denials apply in observe mode.** An unverified identity, an unbound
  identity, a frozen principal, a forged chain, a mismatched or replayed
  intent: these deny even while a class is observed. Observe mode is for
  learning the grant, not for admitting unknown callers.
- **A request can only upgrade its mode.** `mode: enforce` on a request
  enforces an observed class; a request cannot ask for observe.
- **`context.currency` is required with `amount`.** Budgets are per currency.
- **Non-consequential calls fail open** when the PDP is unreachable, as PRD §7
  scopes fail-closed to consequential actions; the outage is journaled and
  reported. `PepClient.decide` treats calls as consequential unless told
  otherwise, and the gateway and adapters always fail closed.
- **Unframed web content is refused.** The converter exempts hosts its
  operator marked trusted from the envelope; this adapter refuses any
  response without it, so do not mark hosts trusted in a converter that
  serves AAB.
