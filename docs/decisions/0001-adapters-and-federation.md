# 0001 — How the web and email adapters and federation ship

- Status: decided, 2026-12-13 (deployment-plan decision DEC-20, option a)
- Scope: what each of the three non-A2A faces means for a deployment, not what
  is built. All three are implemented and tested in this repository (see the
  README's status table).

## Context

The broker is one control plane with adapters in front of it. `install.sh`
deploys the control plane alone; the A2A adapter is the patch to
`bulletproof-a2a-gateway` plus the `aab.pep` library, and the suite deploys the
gateway beside the broker. The web adapter
(Phase 1), the email adapter (Phase 2) and federation (Phase 3) are built, but
each needs something outside the broker before it does anything in a real
deployment:

| Face | Needs |
| --- | --- |
| Web adapter | an agent runtime that reads the web through `aab.pep.web.WebAdapter` (a policy enforcement point that consumes it), and a reachable `bulletproof-markdown-for-agents` with its injection envelope on |
| Email adapter | an organization's mail transfer agent (MTA) that verifies SPF/DKIM/DMARC, writes `Authentication-Results` and hands each message to the adapter (LMTP or milter hook) |
| Federation | another operator's node, pinned by node id, and a decision to interoperate |

The PRD gates each phase on the one before it proving out, and calls
federation "a decision point, not an automatic next step" (PRD §9).

## Decision

1. **Web adapter: wired later, under its own plan.** It is not part of the
   standalone install or the suite until a named consumer exists: a specific
   agent runtime that will read the web through it. That plan wires it into the
   suite installer's picker (the catalog of tools a user chooses from), with the
   converter, and with a container test that an unframed page is refused and a
   framed page from a granted host is read. Until then, operators who want it
   follow [OPERATIONS: Web adapter](../OPERATIONS.md#web-adapter-phase-1).
2. **Email adapter: standalone documentation only.** It runs beside an
   organization's MTA, not in the suite, because neither the suite nor the
   standalone install ships an MTA, and neither is planned to. Its setup is
   [OPERATIONS: Email adapter](../OPERATIONS.md#email-adapter-phase-2).
3. **Federation: a recorded decision point, no further build.** The code ships
   and is inert while `federation.peers` and `federation.publish` are empty,
   which is the default (the starter policy has no `federation` section): the
   federation endpoints are mounted but have nothing to share, discovery
   fetches nothing, and the node accepts only its own reputation reports.
   Listing classes under `federation.publish` serves their signed cards
   publicly even with no peers. Opening
   it (pinning peers in a real deployment, or building discovery beyond pinned
   peers) waits on the PRD's entry gate, internal value shown, and on a new
   decision that also answers the PRD's open question (PRD §11): registry-mediated or
   fully decentralized discovery.

## Consequences

- The default deployment is the control plane (`install.sh`), with the A2A
  gateway beside it in the suite. Web, email
  and federation code paths stay covered by the test suite but are not
  exercised by the install smoke test.
- No installer or compose change follows from this record. The web adapter's
  wiring is new work, planned on its own when a consumer is named.
- A change to any of these three choices is a new decision record that
  supersedes this one.
