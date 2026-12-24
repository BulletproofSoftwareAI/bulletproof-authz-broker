# Operations

## Install

With Docker: `sh install.sh` (see the README's Install section). It runs `compose.yaml`;
the container's entrypoint (`docker/entrypoint.sh`, in the image as `aab-entrypoint`)
creates the node on the first start and keeps the tokens in
`/var/lib/aab/first-run-tokens.json` (0600) only until they are taken:

```bash
docker compose exec authz-broker aab-entrypoint first-run-tokens          # print them
docker compose exec authz-broker aab-entrypoint forget-first-run-tokens   # then delete them
```

Every `aab` command runs the same way inside the container, against the volume's files
(`aab-entrypoint enroll …`, `aab-entrypoint verify-ledger`, `aab-entrypoint token create …`).
The entrypoint never creates a node over an existing ledger or a partial node, nor when
`AAB_SIGNING_KEY`, `AAB_POLICY` or `AAB_TOKENS_FILE` point at your own mounted files;
`AAB_AUTO_INIT=0` turns creation off.

From source: Python 3.12. Dependencies are hash-pinned.

```bash
python3.12 -m venv .venv
.venv/bin/pip install --require-hashes -r requirements.txt
.venv/bin/pip install --no-deps -e .
```

Or the container: `docker build -t aab .` (non-root, hash-pinned; see `Dockerfile`).

## First node, in minutes (F0.11)

```bash
aab init node                       # node key, starter policy, tokens (printed once)
export AAB_SIGNING_KEY=node/node.pem AAB_POLICY=node/policy.yaml \
       AAB_TOKENS_FILE=node/tokens.yaml AAB_LEDGER_PATH=node/ledger.db
aab enroll research --identity did:key:z6Mk…     # starts in observe mode
aab serve                                        # 127.0.0.1:8440
```

Point a PEP at it (`AAB_URL`, `AAB_NODE_ID` = the node id printed by
`aab init`, `AAB_PEP_TOKEN` = the `pep` token). Everything the agent does is
now recorded and nothing is blocked. Watch it:

```bash
export AAB_URL=http://127.0.0.1:8440 AAB_TOKEN=<operator token>
aab feed -f
aab propose research            # review the proposed grant
aab propose research --apply    # write it, switch to enforce, reload
```

## Environment

PDP:

| Variable | Meaning |
| --- | --- |
| `AAB_SIGNING_KEY` | Node Ed25519 key (PEM, 0600). Its did:key is the node id PEPs and peers pin |
| `AAB_POLICY` | Policy file (see `examples/policy.yaml`) |
| `AAB_TOKENS_FILE` | API tokens: `{tokens: [{name, sha256, roles, expires_at}]}` (`expires_at` optional, RFC 3339 UTC such as `"2027-01-01T00:00:00Z"`); create with `aab token create`. Re-read without a restart by `aab token reload` / `POST /v1/tokens/reload` (needs `AAB_ADMIN_WRITES=1`); a bad file is refused and the loaded tokens stay. At start, `aab serve` refuses a bad file with one line (`aab: AAB_TOKENS_FILE rejected: …`). The node never writes this file |
| `AAB_LEDGER_PATH` | SQLite ledger (default `aab-ledger.db`) |
| `AAB_LEDGER_SYNC` | SQLite `synchronous`: `FULL` (default, durable) or `NORMAL` |
| `VAULT_ADDR`, `VAULT_NAMESPACE`, `VAULT_CACERT` | Vault for `vault://` credentials (https only) |
| `AAB_VAULT_TOKEN` / `AAB_VAULT_TOKEN_FILE` | The broker's own Vault token |
| `AAB_VAULT_ALLOW_HTTP=1` | Development only: allow http Vault |
| `AAB_ALLOW_DEV_CREDENTIALS=1` | Development only: allow `dev://` credential refs |
| `AAB_SIEM_URL`, `AAB_SIEM_TOKEN` | Forward every ledger record to the SIEM (best effort, bounded queue) |
| `AAB_AGENTXDR_URL`, `AAB_AGENTXDR_TOKEN`, `AAB_AGENTXDR_TIMEOUT_S` | AgentXDR hold check (off when the URL is unset). Before answering, each decision is sent to AgentXDR's `POST /v1/check` (token with its `ingest` role; timeout default 2.0 s). A call AgentXDR holds that policy would allow becomes `escalate`. See "AgentXDR hold check" below |
| `AAB_ADMIN_WRITES=1` | Let operators enroll agents, apply proposed grants and reload the tokens file over the API (and so from the console). The policy file must then be writable by the service user. Off by default: those calls answer 403 with the CLI command to run instead. Emergency actions (freeze, unfreeze, instance release, token revoke) do not need it; "Which writes AAB_ADMIN_WRITES covers" lists every write and why |
| `AAB_CONSOLE_IDLE_MINUTES` | Minutes without a person's input (pointer, key, wheel, touch) before the console signs out and records why; background polling does not count. Default 15, 0 turns it off, at most 1440 |
| `AAB_CONSOLE_ORIGINS` | Comma-separated exact origins (`scheme://host[:port]`) allowed to send writes when a proxy in front of the broker terminates TLS (the browser's origin is `https://` while the node is reached over plain http) or rewrites `Host`, for a console behind another front end. Empty by default; a browser talking to the node directly needs nothing |
| `AAB_CONSOLE_DIR` | Serve the console from this directory instead of the one in the package |
| `AAB_CONSOLE_BASE_PATH` | The path a front door serves this node under, such as `/authz` (empty by default: the node is reached at the root). The front door strips it before relaying, so the node's routes do not move; the node writes it into the console page, which then sends every API call under it. `/` and URL-safe segments only, no trailing slash, no `.` or `..`; anything else stops `aab serve` with one line. See "Console behind a front door" |
| `AAB_CONSOLE_CREDENTIALS` | `omit` (default) or `same-origin`: whether the console's requests carry this origin's own cookies, for a front door that signs people in with a cookie. The node never reads a cookie; every API call still needs the bearer token. `include` is not offered. See "Console behind a front door" |

### AgentXDR hold check

With `AAB_AGENTXDR_URL` set, the broker asks AgentXDR, inline and before it
answers, whether each call must wait for a verdict (DEC-07). AgentXDR in
`enforce` mode answers `hold` for an unlabeled tool call, an `irreversible` or
`financial` call, or an exfiltration detection; in `shadow` it never holds. A
held call that policy would allow becomes `escalate` with reason
`held for a verdict` and `failed_axis: detection`: it waits on the existing
escalation surface (`/v1/escalations`), and the agent re-submits with
`context.approval_id` once a human approves. A policy deny stays a deny, a
policy escalation keeps its own reason, a hard denial (identity, binding,
frozen, chain) is decided without asking AgentXDR, and in observe mode a hold
shows as `would_be: escalate`.

Label calls with `context.consequence` (`read_only`, `reversible`,
`irreversible`, `financial`). Unset means unlabeled, never read-only; an
amount always makes a call `financial`. The label is part of what a human
approval is bound to.

If AgentXDR cannot answer (down, timeout, error status, or a release that
returns no `disposition`), unlabeled, irreversible and financial calls are
held (fail-closed) and calls labeled `read_only` or `reversible` proceed
(fail-open). The decision record's `hold` field shows each answer
(`{hold, reasons, error}`); an outage is `reasons: ["agentxdr_unavailable"]`.

What is sent is metadata only: agent instance, verb, decision id, origin
(from `context.tainted`), consequence class, data sensitivity and sink trust.
No proof, resource id, reach value or amount. The policy's `detection` section
sets the last two (see `examples/policy.yaml`): `sensitivity` maps each
classification label to AgentXDR's `public` / `internal` / `sensitive` /
`secret` (default: those names to themselves, `confidential` to `sensitive`,
`restricted` to `secret`; an unmapped label sends none), and `trusted_reach`
lists the reach patterns that are trusted sinks (default `[internal]`; any
other reach is `untrusted`; no reach sends no sink trust). AgentXDR holds
sensitive or secret data headed to an untrusted sink as `exfiltration`, and
the broker holds that shape itself when AgentXDR cannot answer, whatever the
call's consequence label. Each check adds one AgentXDR round trip to the
decision: PEPs time out after `AAB_TIMEOUT_S` (default 0.5 s), so keep
AgentXDR's answer well under that or raise it on the PEPs. In Compose,
`127.0.0.1` is the broker's own container: point the URL at an address the
container can reach.

PEP library (`PepClient.from_env`): `AAB_URL`, `AAB_NODE_ID`, `AAB_PEP_TOKEN`,
`AAB_TIMEOUT_S` (default 0.5), `AAB_OUTAGE_JOURNAL` (file for outage records).

CLI remote commands: `AAB_URL`, `AAB_TOKEN`.

## Roles and tokens

`pep`, `attest_x509`, `operator`, `approver`, `auditor`, `responder`. Give each PEP its
own token (`aab token create gateway --roles pep`; load it with `aab token reload` on a node with
`AAB_ADMIN_WRITES=1`, or restart the PDP) so the ledger names which
enforcement point asked. Only grant `attest_x509` to a PEP that terminates
mTLS and verifies the client's X.509-SVID itself. Tokens are stored as SHA-256
hashes only.

`responder` is for an automated responder that contains agents, such as AgentXDR
(`aab token create agentxdr-contain --roles responder`). It may call `POST /v1/freeze`,
and `POST /v1/unfreeze` only for a freeze a responder placed on a target that was
not already frozen: a freeze an operator placed stands until an operator lifts it
(the call answers 403), even if a responder freezes the same target again. It reads nothing else. Its freeze records carry `"role": "responder"`.
A token holding `operator` as well acts as an operator, and so steps up to unfreeze (see Step-up).

**Upgrade note (BREAKING for AgentXDR installs from the broker 0.3.1 era).** If AgentXDR's
contain token holds `operator` (alone or with `responder`), its unfreeze now answers 403
`step-up required: … a machine caller such as AgentXDR must use a responder-only token …`, because
a token holding `operator` must step up and a machine cannot. Before upgrading, re-mint it with
`responder` only (`aab token create agentxdr-contain-2 --roles responder`), configure AgentXDR
with the new token, then remove the old entry (and `aab token reload`) or `aab token revoke` it.
Freezes placed with the old token were recorded as an operator's: they stand until an operator
lifts them, with a step-up.

### Token lifecycle

The host mints; the node lists, reloads and revokes. Tokens are only ever created on the host:

- `aab token create NAME --roles R[,R] [--expires 90d|12h|2027-01-01T00:00:00Z]` writes the hash,
  roles and optional `expires_at` (UTC) into `AAB_TOKENS_FILE` and prints the token once. From
  `expires_at` on, the token answers 401 `token expired at …`. `NAME` is 1 to 100 characters with
  no `/`, no control characters and no leading or trailing whitespace (it is part of the revoke
  URL and the actor in the ledger); a tokens file holding such a name is refused at start and at
  reload.
- `aab token reload [--reason "…"]` (`POST /v1/tokens/reload`, operator, needs `AAB_ADMIN_WRITES=1`)
  re-reads the file. A file that does not parse, fails validation (a value YAML cannot build, such
  as an impossible date, or a role that is not a string included) or lists no tokens is refused
  (422) and the loaded tokens stay. Each reload that adds, removes or changes a token is an
  `aab.tokens.reload` control record naming who reloaded and which names were added, removed or
  changed; a reload that changes nothing records nothing and answers `"unchanged": true`,
  `"recorded": null`.
- `aab token revoke NAME` (`POST /v1/tokens/{name}/revoke`, operator, step-up) stops the token at
  once: every later request answers 401 `token revoked`, an open `GET /v1/feed/stream` ends with
  `event: end` before its next batch (within about half a second when idle), and a ledger export
  in progress stops with a last line `{"export_aborted": "token revoked"}`. The same happens when a
  token expires or a reload drops it (or changes its hash, or leaves it without a role the stream
  needs). It does not need `AAB_ADMIN_WRITES` (revoking a stolen token is an
  emergency) and never touches the tokens file: the revocation is an `aab.token.revoke` control
  record, replayed at every start, that names the token's fingerprint (a one-way digest of its
  stored hash). Mint a replacement under the same name and it works. A token may revoke itself.
- `aab token list` (`GET /v1/tokens`, operator or auditor): names, roles, expiry, revoked, and
  when each was last used. Last use is kept in memory and starts empty when the node starts.
  Hashes are never shown.

### Step-up

A person's destructive change asks for their own token again and a typed reason, checked by the
node on that request: unfreeze, `POST /v1/instances/release`, token revoke, and applying a
proposed grant from the console (`POST /v1/policy/propose/apply`). The body carries
`"step_up": {"token": "<your token again>", "reason": "<8 to 500 characters>"}`. Missing: 403
`step-up required…`; another token (even a valid one) or a bad reason: 403 `step-up refused…`.
The reason goes into the signed record with `"step_up": true`; the re-entered token is never
stored or logged. The CLI (`aab unfreeze`, `aab token revoke`) asks for the reason (or takes
`--reason`) and the token at the terminal, and refuses to run without one rather than reuse
`AAB_TOKEN`. Only `responder`-only tokens are exempt: AgentXDR with such a token freezes and lifts
its own freezes without a step-up, as in 0.4.0. A token holding `operator` (with `responder` or
not) steps up to unfreeze; without a step-up it gets 403 `step-up required: … a machine caller
such as AgentXDR must use a responder-only token …` (see the upgrade note above). `aab unfreeze
--no-step-up` sends no step-up, for a script whose `AAB_TOKEN` is responder-only; the node still
refuses an operator token without one. Freezing never needs one.

## Console

Open `http://127.0.0.1:8440/console/` and sign in with a token. The console shows what that
token's roles allow: operators and auditors see decisions, stats, spend, freezes, the ledger and
enforcement points; approvers see approval requests. The token stays in the page's memory only;
reloading the page signs you out.

Give each person their own `operator` or `approver` token: the ledger records the token's name as
the human actor. Tokens are still created on the node (`aab token create`), never in the console.
Operators and auditors see the tokens under Access (expiry, revoked, last used, and the freezes each
responder token has in place, so AgentXDR's containment is visible); operators can revoke a token
and, where admin writes are on, reload the tokens file. Unfreeze, release of an instance name (the
Release name button on an instance row under Agents & grants), apply and revoke open a step-up
dialog: your token again and a reason. The re-entered token is cleared from the page as soon as it
is read.

Signing in, signing out (with its cause: the person, or the idle limit) and every ledger export are
signed control records (`aab.console.signin`, `aab.console.signout`, `aab.ledger.export`) naming the
token, so an auditor can see who used the console and who took a copy of the ledger. Nothing is
enforced from them. A token's repeated sign-ins or sign-outs within 60 seconds are recorded once,
and each token may export once every 10 seconds. Idle sign-out forgets the token in the browser;
it does not revoke it. Tokens holding only machine roles (`pep`, `responder`, `attest_x509`) cannot sign
in to the console: sign-in answers 403 `console sign-in refused: <role> is a machine role; …` and
the console says so.

A write that a browser marks as coming from another site (`Sec-Fetch-Site: cross-site` or
`same-site`), or, from a browser without that header, whose `Origin` is not this host, is refused
with 403 before the token is checked. Requests that carry neither header (the `aab` CLI,
enforcement points, AgentXDR) are not affected.

### A read-only console token

The `auditor` role is the read-only one: `aab token create NAME --roles auditor`. It reads what the
console shows (decisions, stats, spend, freezes, enforcement points, tokens, the ledger and its
verification, federation quarantine) and can sign in and out of the console, which only adds a
signed record. Every write answers it 403 `token lacks the required role`, with admin writes on or
off (pinned by `tests/test_console_front_door.py`), and the console disables every write control
for it. Give a console that must not change anything an auditor token, never an operator one: a
token pasted into a browser is only as safe as every page on that origin.

### Which writes AAB_ADMIN_WRITES covers

`AAB_ADMIN_WRITES` guards the calls that change the node's configuration from the API: the policy
file and the token set. The others stay role-gated, because the `aab` CLI itself makes them over the
API (so turning writes off must not take them away), because they are incident response or a
person's approval rather than configuration, and because each is a signed control record. A test
lists every route that is not a plain read and fails when a new one is not classified here.

| Write | Who | With `AAB_ADMIN_WRITES` off |
|---|---|---|
| `POST /v1/agents`, `POST /v1/policy/propose/apply`, `POST /v1/tokens/reload` | operator | 403 with the CLI command |
| `POST /v1/freeze`, `POST /v1/unfreeze` | operator (unfreeze steps up), responder | allowed: containment, and AgentXDR's machine contract |
| `POST /v1/instances/release`, `POST /v1/tokens/{name}/revoke` | operator, step-up | allowed: emergencies (`aab token revoke`) |
| `POST /v1/policy/reload` | operator | allowed: activates the file the host wrote, which is how `aab enroll` and `aab propose --apply` take effect |
| `POST /v1/escalations/{id}/approve`, `…/reject` | approver | allowed: a person's decision (`aab approve`, `aab reject`) |
| `POST /v1/federation/discover` | operator | allowed: fetches peers' signed cards into quarantine and reputation |
| `POST /v1/decide`, `/v1/credentials/redeem`, `/v1/observations`, `/v1/outages` | pep | allowed: the enforcement points' data plane |
| `POST /v1/console/signin`, `/v1/console/signout` | operator, approver, auditor | allowed: adds a coalesced signed record only |
| `POST /v1/decisions/verify` | none | allowed: verifies signatures, changes nothing |
| `POST /v1/federation/reports` | a peer's signature | allowed: a signed reputation report |

A deployment that must not change anything from a browser gives the browser an auditor token and
refuses every method but `GET` (and the two console `POST`s) at its front door.

### Console behind a front door

A front door (a reverse proxy with its own sign-in, usually a cookie) can serve the console and
its API under a prefix on its own origin:

- `AAB_CONSOLE_BASE_PATH=/authz`. The front door relays `/authz/...` to the node with the prefix
  stripped (`/authz/console/` to `/console/`, `/authz/v1/policy` to `/v1/policy`). The node writes
  the prefix into the page it serves (the `bp-console-base` meta tag), and the console sends every
  call, `/health` included, under it. `GET /console` redirects to `/authz/console/`.
- `AAB_CONSOLE_CREDENTIALS=same-origin`. The console's requests also carry the origin's own
  cookies, so the front door can ask "is a person signed in?" on every API path, not only on the
  page. Without it (`omit`, the default) a front door that redirects an unsigned request to its
  sign-in page makes every API call fail, because the console never follows a redirect.
- If the front door terminates TLS or rewrites `Host`, list its origin (for example
  `https://dashboard.example`) in `AAB_CONSOLE_ORIGINS`. The node checks a write's `Origin` against
  the scheme it was reached on and its `Host`; behind a TLS front door that scheme is http, and
  `aab serve` (uvicorn) trusts `X-Forwarded-Proto` only from 127.0.0.1 and ::1 unless
  `FORWARDED_ALLOW_IPS` says otherwise, so without the setting every console
  sign-in is refused (403, "cross-site request refused (Origin)"). It fails closed, never open.

Why `same-origin` keeps cross-site request forgery closed: the node never reads a cookie. Every
API call still needs the bearer token in the `Authorization` header, which only the console's own
memory holds and which no other site can make a browser attach. The cookie answers the front
door's question and grants nothing at the node; what another site could make a browser send with
that cookie it could send before, since the setting changes only what the console's own requests
carry. The node still refuses writes a browser marks as cross-site (`Sec-Fetch-Site`, `Origin`),
and the front door keeps its own cookie's defences (`SameSite`, an `Origin` check on writes).
Cookies never go to another origin: `include` is not offered.

What the front door should do as well: ask its sign-in on every path under the prefix (page and
API alike), strip `Authorization` on what it sends to its own sign-in check (which needs the cookie) and
`Cookie` on what it relays to the node, drop `Set-Cookie` from the node's answers, allow `GET`
(plus `POST` to the two console paths) and nothing else for a read-only console, and match paths
exactly. Every answer from the node already carries `Cache-Control: no-store` and
`X-Content-Type-Options: nosniff`, and a trailing slash is a 404, never a redirect.

## Day-2

| Task | Command |
| --- | --- |
| Freeze an agent instance / class | `aab freeze --instance nhi_… --reason "…"` / `--class research` |
| Free an instance name another agent took | Console: Release name on the instance row; or `POST /v1/instances/release {"agent_instance": "…", "owner": "<subject>", "step_up": {"token": "…", "reason": "…"}}` (operator, step-up); with `owner` the name goes to that identity, without it the next verified use owns it |
| Unfreeze | `aab unfreeze --instance … [--reason "…"]` (asks for your token again); with a responder-only token, `aab unfreeze --instance … --no-step-up` |
| List / revoke / reload tokens | `aab token list`, `aab token revoke NAME [--reason "…"]`, `aab token reload` |
| Replay an agent's history | `aab replay --instance nhi_…` |
| Pending approvals | `aab escalations`, `aab approve esc_… --note "…"`, `aab reject …` |
| Reload policy | `aab reload` (an invalid policy is refused; the old one stays active) |
| Verify the ledger | `aab verify-ledger` |
| Export the ledger | `aab export --out ledger.jsonl` |
| Reconstruct a cross-node interaction | `aab reconstruct dcn_… --trail did:key:A=a.jsonl --trail did:key:B=b.jsonl` |

## Backups and keys

- Back up the ledger with SQLite's online backup (`sqlite3 ledger.db ".backup …"`),
  and the node key separately. The ledger is only as trustworthy as the key's
  custody: keep it on the PDP host, 0600, readable by the service user only.
- The node id is the key. Rotating it means a new node id that every PEP and
  peer must pin. Keep the old public key to verify the old ledger
  (`aab verify-ledger --key old.pem`).

## Web adapter (Phase 1)

Not part of `install.sh` ([decision 0001](decisions/0001-adapters-and-federation.md)).
`bulletproof-a2a-gateway` 1.4.0 and later uses it for `POST /api/v1/web/read`, off until
`AAB_WEB_CONVERTER_URL` is set there; suite v1.0.7 (in preparation) is the first to run that route with the
converter. To run the adapter yourself:

Run `bulletproof-markdown-for-agents` reachable from the adapter, with its
injection envelope on and no hosts marked trusted (the adapter refuses
unframed content). Set `web.converter_url` in policy; build the adapter with
`WebAdapter.from_policy(pep, principal_fn, policy.web)`. Grant agents
`web.read: [get]` and the hosts they may read as reach (`web:*.example.com`).

## Email adapter (Phase 2)

The email adapter runs beside your organization's mail transfer agent (MTA). It is
not part of `install.sh` or the suite, which ship no MTA
([decision 0001](decisions/0001-adapters-and-federation.md)).

Your MTA must, at the boundary:

1. verify SPF/DKIM/DMARC and **prepend** `Authentication-Results` with your
   authserv-id (list it in `email.authserv_ids`);
2. **remove** any incoming `Authentication-Results` that claims your
   authserv-id (RFC 8601 §5). The adapter trusts the first header that
   carries a trusted authserv-id.

Then hand each message to `EmailAdapter.receive(raw_bytes)` (for example from
an LMTP or milter hook). Signed intents become decisions; everything else
becomes a non-actionable triage item for the queue named in `email.senders`.
For outbound mail, `EmailAdapter.compose(...)` returns a sealed message for
your MTA to send.

The full standalone setup (installing the library on the mail host, the policy's
`email` keys, the hand-off script `examples/email-handoff.py`, a Postfix pipe
transport, and how to check it) is [EMAIL-ADAPTER.md](EMAIL-ADAPTER.md).

DKIM alignment is checked without a public-suffix list: the signing domain
must equal the From domain or be a parent of it with at least two labels.
Prefer DMARC results from your MTA, which use the organizational domain.

## Federation (Phase 3)

Federation is built and inert while `federation.peers` and `federation.publish` are
empty, the default: its endpoints are mounted but have nothing to share, discovery
fetches nothing, and the node accepts only its own reputation reports. Classes listed
under `federation.publish` get signed cards served publicly, peers or not. Opening it in a deployment is a decision
point ([decision 0001](decisions/0001-adapters-and-federation.md)). To federate two
nodes:

1. Exchange node ids out of band, and pin each other in `federation.peers`
   with a `ceiling` and a `trust` weight.
2. List the agent classes you publish under `federation.publish`.
3. Bind a peer's agent to a local class with the identity
   `card-issuer:<peer node id>` and give it a grant; the peer ceiling still
   caps it.
4. `POST /v1/federation/discover` (operator) refreshes the directory from
   peers; quarantined items are at `GET /v1/federation/quarantine`.
5. Peers submit reputation reports to `POST /v1/federation/reports`; set
   `federation.min_reputation` to stop engaging subjects below it.

## Latency (F0.12)

`tests/test_latency.py` measures in-process decide p99 with durable ledger
writes (`synchronous=FULL`). On the development container it measured about
11 ms against the 50 ms budget. Validate on your hardware under your load.
