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
| `AAB_TOKENS_FILE` | API tokens: `{tokens: [{name, sha256, roles}]}`; create with `aab token create` |
| `AAB_LEDGER_PATH` | SQLite ledger (default `aab-ledger.db`) |
| `AAB_LEDGER_SYNC` | SQLite `synchronous`: `FULL` (default, durable) or `NORMAL` |
| `VAULT_ADDR`, `VAULT_NAMESPACE`, `VAULT_CACERT` | Vault for `vault://` credentials (https only) |
| `AAB_VAULT_TOKEN` / `AAB_VAULT_TOKEN_FILE` | The broker's own Vault token |
| `AAB_VAULT_ALLOW_HTTP=1` | Development only: allow http Vault |
| `AAB_ALLOW_DEV_CREDENTIALS=1` | Development only: allow `dev://` credential refs |
| `AAB_SIEM_URL`, `AAB_SIEM_TOKEN` | Forward every ledger record to the SIEM (best effort, bounded queue) |
| `AAB_AGENTXDR_URL`, `AAB_AGENTXDR_TOKEN`, `AAB_AGENTXDR_TIMEOUT_S` | AgentXDR hold check (off when the URL is unset). Before answering, each decision is sent to AgentXDR's `POST /v1/check` (token with its `ingest` role; timeout default 2.0 s). A call AgentXDR holds that policy would allow becomes `escalate`. See "AgentXDR hold check" below |
| `AAB_ADMIN_WRITES=1` | Let operators enroll agents and apply proposed grants over the API (and so from the console). The policy file must then be writable by the service user. Off by default: those calls answer 403 with the CLI command to run instead |
| `AAB_CONSOLE_IDLE_MINUTES` | Minutes without a person's input (pointer, key, wheel, touch) before the console signs out and records why; background polling does not count. Default 15, 0 turns it off, at most 1440 |
| `AAB_CONSOLE_ORIGINS` | Comma-separated exact origins (`scheme://host[:port]`) allowed to send writes when a proxy in front of the broker rewrites `Host`, for a console embedded behind another front end. Empty by default; same-origin use needs nothing |
| `AAB_CONSOLE_DIR` | Serve the console from this directory instead of the one in the package |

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
own token (`aab token create gateway --roles pep`; restart the PDP to load it) so the ledger names which
enforcement point asked. Only grant `attest_x509` to a PEP that terminates
mTLS and verifies the client's X.509-SVID itself. Tokens are stored as SHA-256
hashes only.

`responder` is for an automated responder that contains agents, such as AgentXDR
(`aab token create agentxdr-contain --roles responder`). It may call `POST /v1/freeze`,
and `POST /v1/unfreeze` only for a freeze a responder placed on a target that was
not already frozen: a freeze an operator placed stands until an operator lifts it
(the call answers 403), even if a responder freezes the same target again. It reads nothing else. Its freeze records carry `"role": "responder"`.
A token holding `operator` as well acts as an operator.

## Console

Open `http://127.0.0.1:8440/console/` and sign in with a token. The console shows what that
token's roles allow: operators and auditors see decisions, stats, spend, freezes, the ledger and
enforcement points; approvers see approval requests. The token stays in the page's memory only;
reloading the page signs you out.

Give each person their own `operator` or `approver` token: the ledger records the token's name as
the human actor. Tokens are still created on the node (`aab token create`), never in the console.

Signing in, signing out (with its cause: the person, or the idle limit) and every ledger export are
signed control records (`aab.console.signin`, `aab.console.signout`, `aab.ledger.export`) naming the
token, so an auditor can see who used the console and who took a copy of the ledger. Nothing is
enforced from them. A token's repeated sign-ins or sign-outs within 60 seconds are recorded once,
and each token may export once every 10 seconds. Idle sign-out forgets the token in the browser;
it does not revoke it. Tokens holding only machine roles (`pep`, `responder`, `attest_x509`) cannot sign
in to the console.

A write that a browser marks as coming from another site (`Sec-Fetch-Site: cross-site` or
`same-site`), or, from a browser without that header, whose `Origin` is not this host, is refused
with 403 before the token is checked. Requests that carry neither header (the `aab` CLI,
enforcement points, AgentXDR) are not affected.

## Day-2

| Task | Command |
| --- | --- |
| Freeze an agent instance / class | `aab freeze --instance nhi_… --reason "…"` / `--class research` |
| Free an instance name another agent took | `POST /v1/instances/release {"agent_instance": "…", "reason": "…", "owner": "<subject>"}` (operator); with `owner` the name goes to that identity, without it the next verified use owns it |
| Unfreeze | `aab unfreeze …` |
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

Not part of `install.sh` or the suite yet; it is wired into the installer under its
own plan once a named agent runtime consumes it
([decision 0001](decisions/0001-adapters-and-federation.md)). To run it yourself:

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
