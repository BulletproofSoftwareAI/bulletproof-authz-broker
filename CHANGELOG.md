# Changelog

All notable changes to `bulletproof-authz-broker` are recorded here. The project follows
[Semantic Versioning](https://semver.org/). The version has one source,
`src/aab/__init__.py` (`__version__`); `pyproject.toml` reads it.

## Unreleased

### Documentation

- The roadmap in `docs/PRD.md` states what each phase is today: 0 to 2 shipped, federation built and off by default. Web is not
  part of `install.sh` and is off in the A2A gateway until a converter is configured. Email is standalone only and accepts signed
  typed intents: the PRD no longer reads as if prose were translated into intents.
- **New overview picture, briefing and slide deck.** They describe 0.5.0. The video is an older one.
- **Email hand-off follow-ups:** if the spool cannot take the line for an intent the broker
  already decided, the script keeps that line, signed decision included, in `error_log` under
  `record` (the retry is denied as `message replayed`, and the guide says how to recover,
  including when a recovered line is too old for `allowed()`). That copy survives only if
  `error_log` can be written, so the guide now puts `error_log` under `/var/log/aab-email/`,
  away from the spool; if it cannot be written either, the line is lost and the script writes
  only the decision id to standard error, after the reply, for the MTA's log. A message in an
  unknown character set (`LookupError` itself, not a `KeyError` or `IndexError`, which defer)
  is recorded once as a non-actionable `rejected` line, with its `Message-ID`, `From` and a
  sha256 of the message, instead of being deferred and then bounced. Short writes to the spool
  are completed, and a line appended after one that a full disk cut short starts on a new
  line. The guide no longer says proxy variables affect the broker connection (the script's
  own transport makes httpx ignore them). The
  guide copies `classification_levels` into the mail host's policy, uses a built-in `regexp:`
  table added to existing `header_checks`, says when to leave that rule out (an upstream
  gateway authenticates), creates the spool and log directories, runs step 4 under `env -i`
  with a check that the log directory is writable, and its `allowed()` also requires
  `surface: email`.

## 0.5.0 — 2026-12-20 — console behind a front door; read-only console

A minor version with several changes that refuse or drop what 0.4.0 accepted, so read the
upgrade note, Security and Changed sections below before upgrading. Writes: a console sign-in
from an origin that names another scheme or host (a proxy that terminates TLS or rewrites `Host`
now needs `AAB_CONSOLE_ORIGINS`) and any browser write marked `same-site`; `POST /v1/unfreeze`,
`/v1/instances/release` and `/v1/policy/propose/apply` from an operator without a step-up (an
AgentXDR contain token holding `operator` must be re-minted as `responder`); a second ledger
export by the same token within 10 seconds (429). Start-up: a tokens file that lists no tokens, or
a token name with `/`, control characters or surrounding whitespace, stops `aab serve`. Reads: a
path with a trailing slash is a 404, not a 307 redirect, and `GET /v1/tokens` no longer returns
`sha256_prefix`. A standalone node with no base path serves the console as before.

### Added (console behind a front door)

- **`AAB_CONSOLE_BASE_PATH`** (for example `/authz`): the node writes the prefix into the console
  page (`bp-console-base` meta tag) and the console sends every call, `/health` included, under it;
  `GET /console` redirects under it. The node's own routes do not move: the front door strips the
  prefix. Empty by default, so a standalone node is unchanged. A malformed value stops `aab serve`.
- **`AAB_CONSOLE_CREDENTIALS=same-origin`** (default `omit`, unchanged): the console's requests
  also carry the origin's own cookies, so a front door with a cookie sign-in can ask for it on
  every API path. The node never reads a cookie and every call still needs the bearer token, so
  cross-site request forgery stays closed (docs/OPERATIONS.md, "Console behind a front door").
  `include` is not offered.
- **Console kit version 2** (`kit.js`): reads both settings from the page; a malformed base is
  ignored and anything but `same-origin` means `omit`. Copy it into bulletproof-agentxdr
  unchanged and update `KIT_SHA256` there to
  `c8d17709e85a62b3d93cd82767feb94fb624076bf308fb1e9b1565a9c71efe19` (AgentXDR's page has no
  meta tags, so its behaviour does not change).

### Upgrade note

- **A node behind a proxy that terminates TLS, or that rewrites `Host` (nginx's default
  `proxy_set_header Host $proxy_host`), now needs `AAB_CONSOLE_ORIGINS`** set to the origin the
  browser uses (for example `https://dashboard.example`). The stricter cross-site check no longer
  lets `Sec-Fetch-Site: same-origin` vouch for an `Origin` that names another scheme or host, so
  without the setting console sign-in answers 403. It fails closed.

### Security

- **Every answer carries `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`**, not
  only the console's files: the API's JSON (policy, ledger records, token metadata), 401s, 403s
  and 404s included.
- **Stricter cross-site check on writes.** `Origin` or `Sec-Fetch-Site` sent twice is refused;
  `Sec-Fetch-Site: same-origin` no longer vouches for an `Origin` naming another host; an
  `Origin` with a query, fragment or user part is refused; and `Origin` must use the scheme the
  request arrived on (an `https://` page behind a TLS proxy that does not forward the scheme to a
  trusting server needs `AAB_CONSOLE_ORIGINS`).
- **Console records under one lock.** A burst of concurrent sign-ins, sign-outs or exports records
  once per token per window; sign-out checks the token before it reads the body (401, not 422).
- **`AAB_CONSOLE_BASE_PATH` segments are matched with `\A…\Z`**, so an embedded newline is refused;
  a 500 also carries `no-store` and `nosniff`.
- **No slash redirects.** `redirect_slashes` is off: `GET /v1/escalations/` is a 404, not a 307
  that names a URL before any token is checked.
- **Which writes `AAB_ADMIN_WRITES` covers is now pinned.** A test lists every route that is not
  a plain read and fails when a new one is not classified; docs/OPERATIONS.md says why each
  role-gated write stays on with admin writes off, and that an `auditor` token (the read-only
  console token, `aab token create NAME --roles auditor`) is refused on every one of them.

### Security (admin consoles plan, Phase 0)

- **Console activity is on the ledger.** `POST /v1/console/signin` (operator, approver or
  auditor) answers what `/v1/whoami` answers and records a signed `aab.console.signin` control
  record; `POST /v1/console/signout` records `aab.console.signout` with its cause (`user`,
  `idle`, `unload` when the page is closed or reloaded, or `error`); every `GET
  /v1/ledger/export` records `aab.ledger.export` before the first byte, so the export lists its
  own record. Machine roles (`pep`, `responder`, `attest_x509`) cannot sign in to the console.
  Nothing is enforced from these records. So that a read-only token cannot flood the signed
  ledger, a token's repeated sign-ins (or sign-outs) within 60 seconds are answered but recorded
  once, and a token may export once every 10 seconds (429 otherwise).
- **Idle sign-out.** The console signs out after `AAB_CONSOLE_IDLE_MINUTES` (default 15) without
  a person's input; background polling does not keep it alive, and input that arrives after the
  limit (after sleep, or in a frozen tab) ends the session instead of extending it. `/v1/whoami`
  and the sign-in answer carry `idle_timeout_s`. Idle sign-out forgets the token in the browser;
  it does not revoke it.
- **Cross-site writes refused.** A state-changing request a browser marks as cross-site or
  same-site (`Sec-Fetch-Site`), or whose `Origin` does not match `Host` when that header is
  absent, answers 403 before authentication. Origins are compared lower-cased and without the
  scheme's default port. Requests with neither header (CLI, enforcement
  points, AgentXDR) pass. `AAB_CONSOLE_ORIGINS` lists exact extra origins for a console behind a
  proxy that rewrites `Host`. Defense in depth: the token is a header, so CSRF was already closed.
- **Shared console kit.** `src/aab/console/kit.js` holds the token, idle sign-out, request
  sending and HTML escaping for this console and AgentXDR's, copied byte for byte and pinned by
  hash in both repos' tests (`tests/test_console_kit.py`), which also run its behaviour under
  Node (`tests/js/kit_behaviour.js`: idle, sleep and wake, limits, requests, escaping).

### Security (admin consoles plan, Phase 3, part 1)

- **Step-up for a person's destructive changes.** `POST /v1/unfreeze` with an operator token,
  `POST /v1/instances/release`, `POST /v1/tokens/{name}/revoke` and `POST
  /v1/policy/propose/apply` need `"step_up": {"token": "<the caller's own token, re-entered>",
  "reason": "<typed reason>"}`: the token must match the bearer's stored hash (another valid token
  is refused) and the reason must be 8 to 500 characters after trimming. Missing: 403 `step-up
  required…`; wrong token or bad reason: 403 `step-up refused…`. The reason is recorded in the
  signed control record with `"step_up": true` (`aab.policy.activate` gains `reason` and
  `step_up` for an apply); the re-entered token is never stored or logged. Only `responder`-only
  tokens keep the 0.4.0 contract (freeze, and lift a responder's freeze, with no step-up); a token
  that holds `operator`, with or without `responder`, steps up to unfreeze, and without one gets 403
  `step-up required: … a machine caller such as AgentXDR must use a responder-only token …`. So
  AgentXDR is unaffected only if its contain token holds `responder` alone (see the BREAKING entry
  under Changed). Freezing never needs one.
- **Token expiry.** A tokens-file entry may carry `expires_at` (RFC 3339 UTC); `aab token create
  --expires 90d|12h|<time>` writes it. An expired token answers 401 `token expired at …`.
- **A token that stops holding stops at once, on long responses too.** An open `GET
  /v1/feed/stream` re-checks its token before every batch and, while idle, every 0.5 seconds: once
  the token is revoked, expired, reloaded out of the tokens file (or back in with another hash, or
  without `auditor`/`operator`), the stream sends `event: end` with `data: {"reason": "…"}` and
  closes. A `GET /v1/ledger/export` in progress re-checks every 1000 records (and every 0.5
  seconds) and, on such a token, stops with a last line `{"export_aborted": "<reason>"}`, which is
  not a record, so no tool takes the cut-off file as a whole export.
- **Token revoke.** `POST /v1/tokens/{name}/revoke` (operator, step-up; `aab token revoke`)
  stops a token at once (401 `token revoked` on every later request; an open feed stream or
  export ends as above). It is an `aab.token.revoke` control record naming
  the token, actor, reason and a fingerprint (a domain-separated digest of the stored hash, not the
  hash), replayed at start, so it survives a restart without the tokens file being writable; a
  token minted again under the same name works. Not behind `AAB_ADMIN_WRITES` (an emergency); a
  token may revoke itself.
- **Tokens reload without a restart.** `POST /v1/tokens/reload` (operator, `AAB_ADMIN_WRITES=1`;
  `aab token reload`) re-reads `AAB_TOKENS_FILE`, records `aab.tokens.reload` (added, removed and
  changed names; count), then swaps. When nothing was added, removed or changed it records nothing
  and answers 200 with the same counts, `"unchanged": true` and `"recorded": null` (`"unchanged":
  false` and the record id otherwise). A file that does not parse, fails validation (including a
  value YAML cannot build, such as `expires_at: 2027-13-45T00:00:00Z`, or a role that is not a
  string) or lists no tokens is refused (422, never quoting the file) and the current set stays;
  `aab serve` refuses the same files at start with one line, `aab: AAB_TOKENS_FILE rejected: …`.
- **Token names are URL-safe and printable.** A token name may not contain `/`, control
  characters, or leading or trailing whitespace (it is a path segment of the revoke URL and the
  actor in the ledger). `aab token create` refuses such a name, and a tokens file holding one is
  refused at start and at reload (`token <n>: name must not …`, by position, never quoting it).
- **Machine roles at console sign-in.** `POST /v1/console/signin` with only `pep`, `responder` or
  `attest_x509` answers 403 `console sign-in refused: <role> is a machine role; …` (it answered the
  generic `token lacks the required role` before); the console shows that it is a machine token.

### Added

- Console: the Access view lists tokens for operators and auditors (roles, expiry, revoked, last
  used, the freezes each responder token has in place, and whether this node allows admin writes),
  with Revoke and Reload tokens file for operators; Release name on each instance row under
  Agents & grants; one step-up dialog (in `console.js`; the shared kit is unchanged) for unfreeze,
  apply, release and revoke, which clears the re-entered token as soon as it is read. The create
  token helper shows `--expires` and the `responder` role and still only prints the host command.
- CLI: `aab token list`, `aab token revoke NAME [--reason]`, `aab token reload [--reason]`,
  `aab token create … --expires`.

### Changed

- **BREAKING for AgentXDR installs whose contain token holds `operator`.** Setups from the broker
  0.3.1 era gave AgentXDR an `operator` (or `operator,responder`) token. `POST /v1/unfreeze` with
  such a token now needs a step-up, which a machine cannot give, so AgentXDR's release of a
  containment answers 403 `step-up required: … a machine caller such as AgentXDR must use a
  responder-only token …`. **Before upgrading**, re-mint AgentXDR's contain token with `responder`
  only (`aab token create agentxdr-contain-2 --roles responder`), give it to AgentXDR, then remove
  or revoke the old one. Freezes placed with the old token were recorded as an operator's and
  stand until an operator lifts them (with a step-up).
- **`aab unfreeze` asks for a step-up**: the reason (or `--reason`) and your token again, at the
  terminal; without a terminal it refuses instead of reusing `AAB_TOKEN`. `aab unfreeze
  --no-step-up` sends no step-up, for a script holding a `responder`-only token that lifts a freeze
  a responder placed; the node still refuses an operator token without one. Scripts that unfreeze
  with an operator token must be run interactively.
- `GET /v1/tokens` is now open to auditors as well as operators and no longer returns
  `sha256_prefix` (no hash or part of one); it adds `machine`, `expires_at`, `expired`, `revoked`,
  `revoked_at`, `revoked_by`, `freezes` (responder tokens) and the node's `admin_writes` and
  `reloadable`. `last_used_at` is unchanged (in memory since start).
- `/v1/whoami` gains `idle_timeout_s`. The ledger gains one control record per console sign-in,
  sign-out and export; a tool that counts records should expect them.

### Documentation

- **Email adapter, standalone** ([docs/EMAIL-ADAPTER.md](docs/EMAIL-ADAPTER.md)): what it needs
  beside an organization's MTA, installing the library on the mail host from a release tag checked
  against its commit with hash-pinned dependencies, a reduced policy file holding only the `email`
  section, every `email` policy key with its default and range, a check to run before wiring, a
  Postfix pipe(8) transport with a `header_checks` rule that drops forged `Authentication-Results`,
  how retries, timeouts and outages behave, how the agent verifies and de-duplicates spool lines,
  and that escalated email intents cannot be completed. New example `examples/email-handoff.py`
  hands one message from the MTA to `EmailAdapter.receive` and appends the result, with the broker's
  signed decision, to a 0600 spool. It returns only 0 or 75 (EX_TEMPFAIL, so the MTA retries instead
  of bouncing), writes one short line and nothing to standard error, logs why it deferred to an
  `error_log`, and refuses plain HTTP to a broker that is not on the same host. Each intent line
  also carries the request the broker decided, so the agent checks every param against the
  decision's `request_digest`. `ca_file` trusts a private-CA TLS proxy, and `--check-broker` checks
  TLS, the token's role and the pinned node id before the MTA is wired. Its settings come
  from a file, since an MTA runs delivery commands with an almost empty environment. Tested by
  `tests/test_email_handoff_example.py`. No code under `src/` changed.
- [Decision 0001](docs/decisions/0001-adapters-and-federation.md) now lists what the federation
  decision point needs before federation is opened: the PRD §9 entry gate shown, a named sponsor, a
  second operator, the registry-or-decentralized discovery choice (PRD §11) and what is published.
  Still no build.

## 0.4.0 — 2026-12-14 — instance names tied to keys; responder role; one binding per class

A minor version: two changes can refuse what 0.3.1 accepted (a second key using an instance
name another key used first, and a policy listing one identity binding under two classes),
so read the upgrade notes below before upgrading. On first start the node rebuilds its
instance-owner table once from the ledger.

### Security

- **An `agent_instance` name now belongs to the identity that first used it.** The name is
  the agent's own claim; until now any key bound to a class could act under any instance
  name, including one another key was using, so an instance freeze, an instance replay or
  AgentXDR's attribution could land on the wrong agent. The first decision whose identity
  verifies and binds ties the name to that identity's subject, across all classes; any
  other identity naming it gets a hard `identity not bound to agent class` deny with detail
  `agent_instance is bound to another identity`, in observe mode too. Views file the
  instance of those denials under `unverified:<name>`, never in the owner's history; the
  class claim held, so the class keeps them. Owners live in a new `instance_owners` table
  in the ledger database (rows are never updated in place). A key rotated out of policy
  no longer holds its names (a card key keeps them while any card issuer is trusted). An
  operator frees a name taken by the wrong agent with `POST /v1/instances/release`, a
  signed control record, optionally naming the identity that gets it. On the first start
  after upgrading, or on a fresh database, the broker rebuilds the table once from the
  ledger (claims and releases in order, against the current policy). Ownership is
  first-come, so per-invocation ids should be unpredictable; the table grows by one row per
  distinct name and is not pruned. **Upgrade note:** a deployment where two keys share an
  instance name will see the later key denied; give each its own name.
- **Policy load refuses one identity binding under two agent classes.** A key listed under
  two classes could act as either, so freezing one class left it working as the other. The
  error names both classes, never the key. `card-issuer:` bindings are exempt (each card
  attests one class, which the binding check enforces), and a key bound by name to one
  class is refused when it presents a card for another. **Upgrade note:** a policy with such
  a binding no longer loads; at start-up the node refuses to start, and `POST
  /v1/policy/reload` keeps the old policy and answers with the error.
- Agent class and instance names in a request may no longer start with `unverified:`, the
  label views use for claims that did not hold; a real agent so named would mix into
  another agent's filing (422).

### Added

- **`responder` role** for an automated responder such as AgentXDR, instead of a full
  `operator` token. It may call `POST /v1/freeze`, and `POST /v1/unfreeze` only for a
  freeze a responder placed on a target that was not already frozen: an operator's freeze
  stands until an operator lifts it (403), even after a responder freezes the same target
  again. It reads and decides nothing (`GET /v1/whoami` still answers it). Its freeze
  records carry `"role": "responder"`; other control records keep their shape. A token
  that also holds `operator` acts as an operator.

### Documentation

- [Decision 0001](docs/decisions/0001-adapters-and-federation.md) records how the three
  non-A2A faces ship: the web adapter is wired into the installer later under its own
  plan, once a named consumer exists; the email adapter runs beside an organization's
  MTA and is documented for standalone use only; federation is built, inert by default (no
  peers, nothing published), and a decision point before it is opened. The README and OPERATIONS say so.

## 0.3.1 — 2026-12-13 — AgentXDR hold check; install.sh verifies the image signature

A patch version, as chosen for this release: everything added is opt-in and off by default (no
`AAB_AGENTXDR_URL`, no `context.consequence`, no `detection` section means the same decisions,
digests and records as 0.3.0), and the install change closes a gap in how 0.3.0 installs.

### Security

- **`install.sh` checks the release image's signature before it runs it.** After the pull it
  reads the image's registry digest, runs `cosign verify` on that digest for this
  repository's release (the organisation's shared `tool-release.yml` identity, issuer GitHub
  Actions, and `--certificate-github-workflow-repository
  BulletproofSoftwareAI/bulletproof-authz-broker`, without which another Bulletproof tool's
  signed image would also pass), and runs exactly that digest (`AAB_IMAGE` in `.env` becomes
  `<image>:<version>@sha256:…`). A signature that does not verify, a digest it cannot pin, or
  a missing `cosign` stops the install before anything starts; the message names the ways
  on: install cosign, `--build` from a checkout, or `AAB_SKIP_VERIFY=1` to run it unchecked
  (said out loud). `--build` and an image named by `AAB_IMAGE` are not signature-checked, as
  before. v0.3.0's `install.sh` pulled by tag and checked nothing.

### Added

- Optional `context.consequence` on the decision contract (`read_only`, `reversible`,
  `irreversible`, `financial`). Unset means unlabeled. When set it is part of the request
  digest and of what a human approval is bound to; when unset, digests, approval
  fingerprints and ledger records are byte-identical to before.
- **AgentXDR hold check (DEC-07), off by default.** With `AAB_AGENTXDR_URL` set, each
  decision is checked inline against AgentXDR's `POST /v1/check` before the
  broker answers. A call AgentXDR holds (enforce mode: an unlabeled tool call, an
  irreversible or financial call, or an exfiltration detection) that policy would allow
  becomes `escalate` (`held for a verdict`, `failed_axis: detection`) and waits for a
  human on the existing escalation surface. When AgentXDR cannot answer, unlabeled,
  irreversible and financial calls are held and calls labeled `read_only` or
  `reversible` proceed. Decision records carry a `hold` field when the check is on.
  Settings: `AAB_AGENTXDR_URL`, `AAB_AGENTXDR_TOKEN`, `AAB_AGENTXDR_TIMEOUT_S` (also
  passed through by `compose.yaml`). Needs AgentXDR 0.4.4 or later (`POST /v1/check`).
- **Exfiltration holds through the broker.** The AgentXDR hold check now sends the
  call's data sensitivity and sink trust, from a new optional policy section
  `detection` (`trusted_reach`, default `[internal]`; `sensitivity`, classification label
  to AgentXDR's scale, default `confidential` -> `sensitive`, `restricted` -> `secret`).
  AgentXDR's exfiltration rule (sensitive or secret data to an untrusted sink) can now
  hold a broker call, and when AgentXDR cannot answer, a call of that shape is held even
  if labeled `read_only` or `reversible`. Before this, a `confidential` or `restricted`
  resource sent no sensitivity and no sink trust was sent at all.
- The hold check now calls AgentXDR's `POST /v1/check` (answers without recording a
  step) instead of `/v1/ingest/router`, so AgentXDR records each decision once, from
  this broker's feed. The decision record's `hold` field also carries the `sink_trust`
  and `data_sensitivity` sent. Needs AgentXDR with `/v1/check`; an AgentXDR without it
  answers 404, which the broker treats as unavailable (fail stance as above).

## 0.3.0 — 2026-12-11 — one-command standalone install

A minor version because the install needs an image with the new entrypoint: `install.sh` and
`compose.yaml` pin this version's image, and the 0.2.2 image has no entrypoint.

### Fixed

- A caller whose claim did not hold was charged to the agent it named. The ledger records the
  principal a caller *claimed*, with `principal.identity.verified` and, for a verified
  identity not bound to the class it named, the reason `identity not bound to agent class`.
  Anyone can send an `X-AAB-Principal` header naming any agent, and a `did:key` costs nothing
  to make, so in both cases the named class and instance prove nothing. Yet `/v1/replay` and
  `aab replay` listed such decisions in the named agent's history, `/v1/stats` counted them
  under its class, `aab feed`, the console's decision feed, class activity and instance list
  showed them as that agent, an observation on one was filed under it, and cross-node
  reconstruction named it as the agent. They are now filed under `unverified:<name>`
  (`aab/attribution.py`); replay `unverified:<name>` to see the impersonation attempts.
  Decision records are unchanged: they still record the claim, as evidence. A new observation
  on such a decision records the `unverified:` label. A bound identity denied only for its
  version (unpinned, or not what its card attests) is still attributed to its agent. The
  console no longer offers to freeze an instance named only by such a caller.
- Regression tests drive the broker's `aab-principal-v1` vectors (sha256 `64c246b6…`) through
  `decide` and check replay, stats, the CLI line, observations, reconstruction and the console.

### Added

- `install.sh` (POSIX sh) checks prerequisites and pulls this version's release image. When
  that image can't be pulled, it builds the image from the checkout instead; `--build` always
  builds. It starts the broker, waits for `/health` and prints the URL, node id and next step.
  - It refuses a busy port and a `compose.yaml` it did not write.
  - An install directory is bound to the compose project recorded in its `.env`. A run whose
    `AAB_PROJECT` names another project is refused before Docker is called, so a stray
    variable can't uninstall or purge another install's data, or re-point the directory.
    Uninstall is also refused when `.env` does not record the project at all.
  - Re-running keeps the node.
  - `--uninstall` keeps the data volume; `--uninstall --purge` deletes it, the image and the
    install files.
  - `--tokens-out FILE` writes the first-run tokens to a 0600 file instead of the terminal.
- `compose.yaml`: one hardened service (read-only root, no capabilities, no-new-privileges),
  published on 127.0.0.1 by default, with a named volume for the node key, policy, tokens and
  ledger.
- Image entrypoint `aab-entrypoint` (`docker/entrypoint.sh`): on the first `serve` with the
  default layout it creates the node inside the container, so no credential is passed on a
  command line; the tokens wait in a 0600 file on the volume until taken. It refuses to create a
  node over an existing ledger or a partial node, and leaves operator-mounted files alone.
- CI job `install-standalone`: `scripts/install_smoke.sh` on a clean runner with no other
  Bulletproof tool (install, `/v1/decide`, re-run, uninstall, reinstall, purge).

### Changed

- The image's default `AAB_SIGNING_KEY`, `AAB_POLICY` and `AAB_TOKENS_FILE` now point at
  `/var/lib/aab/node/`; setting them yourself works as before. `AAB_LEDGER_PATH` is unchanged.
  The entrypoint passes every argument to `python -m aab`, so existing `command:` overrides keep
  working.

## 0.2.2 — 2026-12-10 — federation causal order

A fix to cross-node evidence reconstruction.

### Fixed

- `reconstruct()` (federation, `aab reconstruct`) now lists every parent step before its
  children. It sorted steps by `(ts, decision_id)`, but `ts` has millisecond precision, so two
  decisions in the same millisecond fell back to the random part of their ULIDs and a child could
  be listed before its parent (a clock running behind on another node did the same). Steps are now
  in topological order over their parent links; `(ts, decision_id)` only breaks ties among steps
  that are ready at the same time, so the order is deterministic. A step whose parent is in no
  trail is ready from the start, and `root` and `missing` are unchanged. This is the intermittent failure of
  `test_interaction_reconstructable_from_both_ledgers` that PRs #4 and #5 (0.2.1) noted as a known
  flake; the bug was present since 0.1.0.

## 0.2.1 — 2026-12-10 — ledger read lock, dependency cooldown

A race fix, and the five pins that were younger than the 14-day dependency cooldown moved
past it.

### Fixed

- Ledger reads are now thread-safe. The ledger shares one SQLite connection across the
  server's threadpool, and reads (`get`, `tail`, `replay`, `iter_all`, `iter_kind`, `iter_class`,
  `decision_counts`, `pep_counts`, `spend_rows`, escalation lookups, `head`) did not take the
  ledger lock, so concurrent requests (the console polling `/v1/feed`, stats, peps, export) could
  collide with an append and fail with an intermittent HTTP 500. Every statement now runs under the
  lock; iterators fetch bounded batches under it and yield outside it, so a slow consumer never
  blocks decisions.
- Five pinned dependencies were younger than the 14-day dependency cooldown. v0.1.0 and v0.2.0
  shipped `requirements.txt` pins that were less than 14 days old when they were released, which
  broke the suite's policy. Each is now the newest release uploaded to PyPI on or before
  2026-11-26, the cutoff 14 days before this release, that the declared ranges allow:

  | Package | Was (uploaded) | Now (uploaded) |
  |---|---|---|
  | `fastapi` | 0.166.0 (2026-12-09) | 0.165.0 (2026-11-18) |
  | `uvicorn` | 0.56.0 (2026-12-07) | 0.54.0 (2026-09-25) |
  | `uvloop` | 0.24.0 (2026-12-08) | 0.23.0 (2026-10-01) |
  | `idna` | 3.21 (2026-12-04) | 3.20 (2026-09-17) |
  | `opentelemetry-api` | 1.46.1 (2026-12-04) | 1.45.2 (2026-10-29) |

  The broker uses no API that is only in the newer versions. `opentelemetry-api` 1.45.2 still
  carries the GHSA-mf5v-w3w3-f6cg fix. `requirements-dev.txt` is regenerated to match.

### Added

- `scripts/check_pin_cooldown.py`, run in CI: it fails when any pin in `requirements*.txt` (or
  a file they include) was uploaded to PyPI less than 14 days ago, measured on the files the
  pin's hashes allow; anything it cannot date is an error. The `requirements*.in` headers say
  how to regenerate so that no pin is inside the cooldown (`--exclude-newer`).

## 0.2.0 — 2026-12-10 — operator console

The API the console needs, and the console route.

### Added

- `GET /v1/whoami` (any role): the caller's token name and roles, the node id, and whether admin
  writes are on.
- Read models for operators and auditors: `GET /v1/policy` (classes, modes, grants, credential
  refs, federation peers), `GET /v1/stats?hours=` (per-hour allow/deny/escalate/would-deny counts,
  denials by axis or reason, per class), `GET /v1/spend`, `GET /v1/freezes` (current freezes with
  reason, actor and time), `GET /v1/peps` (per enforcement point, last 24 h), and
  `GET /v1/ledger/export` (the ledger as streamed NDJSON, as `aab export`).
- `GET /v1/tokens` (operator): token names, roles, an 8-hex hash prefix and when each was last
  used since the PDP started. Never the token or its full hash.
- Admin writes, off unless `AAB_ADMIN_WRITES=1`: `POST /v1/agents` (enroll, as `aab enroll`) and
  `POST /v1/policy/propose/apply` (as `aab propose --apply`). Each validates, writes the policy
  file atomically, activates it and records a control record naming the caller; if anything
  fails, the previous file and policy stay. When off, they answer 403 with the equivalent CLI
  command.
- `/console`: the console's static files, same origin, with a strict Content-Security-Policy
  (`default-src 'self'`, no inline script or style), `nosniff`, `no-referrer` and `no-store`.
  Files come from the package directory `aab/console/`, or `AAB_CONSOLE_DIR`.

### Fixed

- `propose --apply` no longer drops escalation, tainted-content and time-window rules. The
  proposal is merged into the existing grant (capabilities and reach are unions, the ceiling is
  the higher one; time windows, escalation, tainted-content escalation and an existing budget are
  kept). `GET /v1/policy/propose` returns that merged `result` and its `proposal_digest`; apply
  (CLI and API) refuses if the grant it would write differs from the reviewed one.
- Enrolling an identity that is already bound to another class is refused (`aab enroll` and
  `POST /v1/agents`, 409): it would let an enforced agent name a new observe-mode class.
- A policy activation writes its ledger record before it takes effect, so a ledger failure leaves
  the previous policy active. A failed API write restores the previous file on any error.
- Name and id patterns in policy validation no longer accept a trailing newline, and a rejected
  agent class name is no longer echoed in the error.
- Policy rewrites use a unique temp file, and `POST /v1/policy/reload` is serialized with the API
  writes.

### Changed

- The policy file keeps its file mode when it is rewritten (`aab enroll`, `aab propose --apply`,
  the new write endpoints).
- Stats and enforcement-point counts are computed in SQL; proposals stream the class's records.
- `aab enroll` and the enroll endpoint share one implementation (`aab.observe.enroll_agent`).
- The ledger has an index on `ts` for time-window reads.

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
