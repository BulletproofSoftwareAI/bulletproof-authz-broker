# A2A adapter: `bulletproof-a2a-gateway` patch

The A2A enforcement point is the existing gateway, changed to authorize every
invoke through this control plane. The change lives in that repository: it was
merged as gateway PR #17 and ships in `bulletproof-a2a-gateway` 1.2.17 (off unless
`AAB_URL` is set). The `git format-patch` file below is kept as the reviewed
change against `BASE_COMMIT`; use gateway 1.2.17 or later rather than applying it.

| File | What |
| --- | --- |
| `0001-Authorize-every-invoke-through-bulletproof-authz-bro.patch` | The change (one commit) |
| `BASE_COMMIT` | The gateway commit the patch applies to |

## What the patch does

With `AAB_URL` set (off by default; the gateway behaves exactly as before without it):

- REST (`POST /agents/{id}/invoke`) and MCP invokes block on `POST /v1/decide`
  with `action = a2a.invoke:invoke`, `resource = agent:<agent id>`, the
  caller's principal from `X-AAB-Principal` and its chain from
  `X-AAB-Delegation` (base64url JSON).
- The invoke runs only on a decision signed by the pinned node key
  (`AAB_NODE_ID`) that echoes this exact call (principal, chain, action,
  resource, surface) and has not expired. Anything else is a deny.
- PDP unreachable means deny (fail closed); the outage is reported to
  `/v1/outages` on recovery.
- An allow that carries an obligation (e.g. a brokered credential) is denied:
  the gateway cannot inject credentials yet, and a PEP that cannot fulfil an
  obligation must not act on the allow.
- The invoked agent receives its delegation chain in `AAB_DELEGATION_CHAIN`
  so its own calls are evaluated as the intersection with its caller's grant.
  `AAB_PEP_TOKEN` is withheld from invoked agents.

Settings (gateway `.env`): `AAB_URL`, `AAB_NODE_ID`, `AAB_PEP_TOKEN`,
`AAB_TIMEOUT_S` (default 0.5), `AAB_A2A_CLASSIFICATION` (default `internal`;
per agent `classification:` in the registry overrides it), `AAB_A2A_REACH`
(default `internal`), `AAB_REQUIRED` (refuse to start without `AAB_URL`).

## Apply it

```bash
cd bulletproof-a2a-gateway
git checkout "$(cat /path/to/bulletproof-authz-broker/integrations/a2a-gateway/BASE_COMMIT)"
git switch -c aab-pep
git am /path/to/bulletproof-authz-broker/integrations/a2a-gateway/0001-*.patch
pip install --require-hashes -r requirements-dev.txt && pytest -q
```

The gateway's own suite passes with the patch applied (it adds `tests/test_authz.py`,
including a test that no invoke route bypasses the gate).

## End-to-end test

`tests/integration/test_a2a_gateway.py` in this repository applies the patch to
a fresh worktree of a gateway checkout, serves a real PDP on a loopback port,
and drives the patched gateway:

```bash
AAB_GATEWAY_CHECKOUT=/path/to/bulletproof-a2a-gateway .venv/bin/python -m pytest -q tests/integration
```

The gateway checkout's Python dependencies must be importable from the
interpreter running the test. In this repository's CI job, the job installs them.
