# Email adapter, standalone

The email adapter (PRD Phase 2) puts the broker between your mail server and the agent
that reads mail, so a message can make the agent do something only when a counterparty's
agent signed a typed request for it and the broker allows that request. Everything else,
including every message written by a person, becomes a triage item that a person reads and
that is never actionable.

It runs **beside your organization's mail transfer agent (MTA)**, on the mail host or next
to it. It is not part of `install.sh` or the Bulletproof suite, because neither ships an
MTA and neither is planned to ([decision 0001](decisions/0001-adapters-and-federation.md)).
This page covers the adapter from the MTA to the spool file; how your agent reads the spool
is in [Reading the spool](#reading-the-spool).

```text
internet ─▶ your MTA ──────────────▶ hand-off script ─▶ EmailAdapter.receive()
            (SPF/DKIM/DMARC,          (one message on    │
             Authentication-Results)  standard input)    ├─ signed intent ─▶ broker /v1/decide ─▶ allow | escalate | deny
                                                         └─ anything else ─▶ triage item (never actionable)
                                                                  │
                                              results.jsonl ◀─────┘  owned by the aab-email user (0600)
                                                    │
                                                    └─▶ your agent, on this host: verifies each intent line's signed decision, acts once per decision_id
```

## What you need

| Need | Where it comes from |
| --- | --- |
| A running broker the mail host reaches over TLS, or on the same host | `install.sh`, or `aab serve` ([OPERATIONS: First node](OPERATIONS.md#first-node-in-minutes-f011)). The broker listens on `127.0.0.1:8440` by default. Across a network, put a TLS proxy in front of it: the PEP token goes in every request, and the script refuses plain `http://` to anything but a loopback address |
| A PEP token just for the email adapter | `aab token create email-adapter --roles pep`, then restart the broker, or run `aab token reload` on a broker started with `AAB_ADMIN_WRITES=1` ([Roles and tokens](OPERATIONS.md#roles-and-tokens)) |
| The broker's node id (`did:key:…`) | printed by `aab init`; the did:key of `AAB_SIGNING_KEY`. The adapter pins it and trusts no other signature |
| An `email` section in the broker's policy | below. The adapter and the broker must use the **same** `email` section: the broker re-derives each action from what the sender signed and refuses anything else |
| An MTA that authenticates senders | it must verify SPF/DKIM/DMARC and **prepend** `Authentication-Results` with its own authserv-id, and **remove** any incoming `Authentication-Results` that claims that id (RFC 8601 §5). The adapter trusts the first header carrying an id from `email.authserv_ids` |
| Python 3.12 on the mail host | for the adapter library and the hand-off script |

## 1. Install the library and the script on the mail host

Install the release your broker runs, with the hash-pinned dependencies, into its own
virtual environment, and check you got the commit that release names. For v0.4.0 that is
`7e0c7f733b337e05048c1b7eb456e41b6bd16787`:

```bash
python3.12 -m venv /opt/aab-email
git clone --branch v0.4.0 --depth 1 https://github.com/BulletproofSoftwareAI/bulletproof-authz-broker.git /opt/aab-email/src
git -C /opt/aab-email/src rev-parse HEAD    # must print 7e0c7f733b337e05048c1b7eb456e41b6bd16787
/opt/aab-email/bin/pip install --require-hashes -r /opt/aab-email/src/requirements.txt
/opt/aab-email/bin/pip install --no-deps /opt/aab-email/src
```

The hand-off script, `examples/email-handoff.py`, is newer than v0.4.0 and ships with the
next release. Until then, take it from `main` at a commit you have read, and keep that
commit id with your install record:

```bash
git -C /opt/aab-email/src fetch --depth 1 origin <commit>
git -C /opt/aab-email/src show <commit>:examples/email-handoff.py > /opt/aab-email/email-handoff.py
```

It runs on the v0.4.0 library unchanged. From the next release on, use the copy in that
release's `examples/` instead. The rest of this page runs it as
`/opt/aab-email/bin/python /opt/aab-email/email-handoff.py`.

## 2. The policy's `email` section

Add it to the broker's policy file (see the `email:` block in
[`examples/policy.yaml`](../examples/policy.yaml)) and reload the broker (`aab reload`).

The adapter reads only the `email` section. Give it a file that holds just that section,
byte for byte the same as the broker's, plus the two keys every policy file needs, so the
internet-facing mail host does not hold your agents, grants and thresholds:

```yaml
policy_version: "email-adapter"
agents: {}
email:
  # the broker's email section, copied unchanged
```

Copy the section again whenever you change it on the broker.

| Key | Default | Meaning |
| --- | --- | --- |
| `authserv_ids` | `[]` | Host names your MTA writes as the authserv-id in `Authentication-Results`. With none listed, no sender ever counts as authenticated |
| `senders` | `{}` | Authenticated legacy senders (an address or a domain) and the triage queue their mail goes to. Unauthenticated mail is quarantined |
| `intents` | `{}` | Each typed intent a counterparty agent may send: `capability`, `verb`, `resource`, `classification`, optional `reach`, `amount` + `currency`, and `params` (types `id`, `string`, `decimal`, `currency`, `int`, `enum`). Templates in `resource` and `reach` may use only required `id`/`enum`/`int` params and `{sender_domain}` |
| `replay_window_s` | `86400` | The longest life a sender may give a signed intent (`exp - iat`), 60 to 604800 seconds. Each intent expires at its own `exp`, which the sender chooses within this limit |
| `outbound_from` | none | The address the adapter sends from. Outbound mail is refused until it is set |
| `max_bytes` | `10000000` | Larger messages become an `oversized` triage item, 1024 to 50000000 |
| `triage` | built in | Word lists that flag money movement, credential requests and urgency, and `max_summary_chars` (100 to 10000) for the excerpt a person sees |

The counterparty agent also needs a grant in the broker's `agents:` that covers the intent's
capability, classification and `email:<their domain>` reach; the broker checks all four axes
and any budget or escalation threshold, exactly as for A2A.

## 3. The hand-off script's settings

The script takes one message on standard input, runs it through `EmailAdapter.receive`, and
appends one JSON line per message to a spool file. It reads its settings from a JSON file
named on its command line, because MTAs start delivery commands with an almost empty
environment:

```json
{
  "url": "https://broker.example.internal:8440",
  "token_file": "/etc/aab-email/pep.token",
  "node_id": "did:key:z6Mk...",
  "policy": "/etc/aab-email/policy.yaml",
  "mailboxes": ["ap@example.org"],
  "spool": "/var/spool/aab-email/results.jsonl",
  "outage_journal": "/var/spool/aab-email/outages.jsonl",
  "error_log": "/var/spool/aab-email/errors.jsonl",
  "ca_file": "/etc/aab-email/broker-ca.pem",
  "timeout_s": 10.0
}
```

- `mailboxes` are the addresses this adapter receives for; a signed intent must name one.
- The token file must be readable by the script's user only (`chmod 600`); the script
  refuses it otherwise. The spool, the outage journal and the error log are created `0600`.
- `timeout_s` (default 10, at most 120) must be well above the slowest decision your broker
  gives, including any hold check it makes. See [Retries](#retries-timeouts-and-outages).
- `error_log` is where the script writes why it deferred a message. Nothing else records it.
- `ca_file` (optional) is the CA certificate of a TLS proxy signed by your own CA. When it
  is set, only that CA is trusted for the broker connection; without it, the system's CAs.

## 4. Check it, before you wire the MTA

As the `aab-email` user, on the mail host:

```bash
printf 'From: someone@outside.example\r\nTo: ap@example.org\r\nSubject: hello\r\n\r\nplease wire 9000 today\r\n' \
  | /opt/aab-email/bin/python /opt/aab-email/email-handoff.py /etc/aab-email/handoff.json
echo "exit $?"
tail -n 1 /var/spool/aab-email/results.jsonl
```

The script prints `handled as triage`, then `exit 0`. The spool line has
`"kind": "triage"`, `"actionable": false`, `"disposition": "quarantine"` (no
`Authentication-Results` from your MTA, so the sender is not verified),
`"sender_verified": false` and `"flags"` holding `money_movement`, `urgency` and
`suspected_phishing`.

Then check the broker connection exactly as the script will make it (TLS, token, node id):

```bash
/opt/aab-email/bin/python /opt/aab-email/email-handoff.py --check-broker /etc/aab-email/handoff.json
```

It prints `broker reachable as email-adapter; node id matches` and exits 0.

Any other output from either command means the MTA would defer messages: fix it before
step 5. A line starting `4.3.5` is a settings problem; `/var/spool/aab-email/errors.jsonl`
says which. `4.4.1 broker not reached: SSLError`, or another TLS error, usually means the
proxy's CA is not trusted: set `ca_file`.

## 5. Wire your MTA

Any MTA that can run a command per message, with the message on standard input, and that
treats exit status 75 as "try again later" works. With Postfix, a
[pipe(8)](https://www.postfix.org/pipe.8.html) transport:

`/etc/postfix/master.cf`:

```text
aab-email unix  -       n       n       -       -       pipe
  user=aab-email argv=/opt/aab-email/bin/python /opt/aab-email/email-handoff.py /etc/aab-email/handoff.json
```

`/etc/postfix/transport` (then `postmap /etc/postfix/transport`):

```text
ap@example.org    aab-email:
```

`/etc/postfix/main.cf`: add the table to `transport_maps`, keeping any tables already there:

```text
transport_maps = hash:/etc/postfix/transport
```

The address must also be one Postfix accepts at `RCPT TO`: by default it rejects unknown
local recipients (`local_recipient_maps`), so list it there or in your virtual maps.

Remove forged `Authentication-Results` that claim your authserv-id before they reach the
adapter. With Postfix, a `header_checks` rule (replace `mx.example.org` with your id). It
drops every incoming `Authentication-Results` that mentions your id anywhere, including one
that hides it after a comment (`Authentication-Results: (x) mx.example.org; …`) or a folded
line (`[\s\S]` also matches the line breaks of a folded header); dropping a
foreign server's header that mentions it costs nothing, since the adapter trusts only yours:

```text
# /etc/postfix/main.cf
header_checks = pcre:/etc/postfix/header_checks
# /etc/postfix/header_checks
/^Authentication-Results:[\s\S]*mx\.example\.org/   IGNORE
```

Postfix inspects headers that milters add with a separate table, `milter_header_checks`, so
this rule leaves the header your own milter (for example OpenDKIM or OpenDMARC) adds. Check
that on a real message after wiring. A message your milter skipped (for example under
`milter_default_action = accept`) then has no trusted header, so its sender is unverified
and the mail is quarantined: the safe outcome.

Then `postfix reload`. The `aab-email` user owns `/etc/aab-email/pep.token` and
`/var/spool/aab-email/`.

## What the script returns

pipe(8) bounces a message on any exit status it does not know, and reports what the command
wrote to standard output and standard error, in the bounce notice too. So the script returns
only these, writes one short line to standard output and nothing to standard error:

- `0`: handled and recorded.
- `75` (EX_TEMPFAIL), with an RFC 3463 code on standard output; the MTA keeps the message
  and retries:
  - `4.4.1`: the broker gave no decision for a signed intent. It was unreachable, timed out,
    or refused the token (wrong, expired, revoked, or rate-limited). The adapter fails
    closed, so the script defers rather than record a denial that is only an outage.
  - `4.3.0`: the spool could not be written, or the adapter failed on this message. The
    reason is in `error_log`, never in the reply.
  - `4.3.5`: the settings are broken.

A message that keeps being deferred stays queued until Postfix's `maximal_queue_lifetime`
(one setting for the whole host, 5 days by default) and is then bounced with that line.
Leave it as it is: lowering it would bounce all deferred mail on the host, and it would
protect nothing here (see below).

## Retries, timeouts and outages

- **Expiry.** Each signed intent expires at its own `exp`. A message retried after that is
  recorded as an `invalid_signed_intent` triage item, exit 0: never actionable.
- **A slow answer looks like an outage, and the retry is then refused.** The broker spends
  an intent's id (`jti`) when it decides. If it decides but answers after `timeout_s`, the
  script defers, and the retry is denied with reason `message replayed`. So set `timeout_s`
  well above your broker's slowest decision, and treat a `message replayed` denial as
  "look up the first decision": find the broker's decision for that `message_id` in
  `aab export` before telling anyone the request was refused.
- **During an outage** every signed intent is deferred before its sender is checked, so
  anyone can add messages to your queue until the broker is back. Watch the queue size.
- **The outage journal** records each failed call, but every message runs in a new process,
  so the end of an outage is never reported to the broker's `/v1/outages`. Read
  `outages.jsonl` yourself when you review an incident.

## Reading the spool

The spool is where trust passes from the broker to your agent. A line means:

| `kind` | `outcome` | What the receiving agent does |
| --- | --- | --- |
| `intent` | `allow` | may act on `intent_type` with `params`, **after** verifying `decision` (below), and only once per `decision_id` |
| `intent` | `escalate` | **nothing, ever.** See [Escalations](#escalations) |
| `intent` | `deny` | nothing; `reason` says why (`message replayed`: see above) |
| `triage` | | nothing: a person reads `subject` and `excerpt` (defanged, fenced) with `sender_verified`, `flags` and `disposition` (`quarantine` or `route` to `queue`). `actionable` is always `false` |

Each intent line carries the broker's signed decision in `decision`. The signature covers
the decision, the action (`capability`, `verb`), the resource id, the sender's did
(`subject`) and the decision id, so the agent acts on those values **from `decision`**, never
from the line's own copies. It does **not** cover `params` such as an amount: those are only
as trustworthy as the spool file itself (see below). A decision expires soon after it is issued (its `expires_at`), so the agent checks the
signature with the longest delay it accepts between receipt and action:

```python
from aab.peers import PortableDecisionError, verify_portable_decision

NODE_ID = "did:key:z6Mk..."  # the broker's node id, pinned in the agent's own configuration

def allowed(line: dict) -> bool:
    if line.get("kind") != "intent" or line.get("outcome") != "allow":
        return False
    try:
        d = verify_portable_decision(line["decision"], {}, self_node=NODE_ID, max_age_s=3600)
    except (PortableDecisionError, KeyError, TypeError):
        return False
    return (d["decision"] == "allow" and d["decision_id"] == line["decision_id"]
            and d["subject"] == line["sender_did"])

# Then act on line["decision"]["action"] and line["decision"]["resource"]["id"], not on intent_type.
```

Keep the `decision_id`s you have acted on and skip any you have seen: a reader that starts
again from the top of the file would otherwise act twice.

The spool is `0600` and owned by `aab-email`, and that file permission is what protects
`params`. Run the agent's reader on the mail host as the `aab-email` user. If the agent runs
elsewhere, carry the lines over a channel that authenticates the mail host and protects
integrity (for example mutually authenticated TLS), and treat anyone who can write the spool
or that channel as able to change `params`. The decision's signature still lets the agent
reject an invented intent line or one whose action, resource or sender was changed. Triage
lines are unsigned and never actionable.

## Escalations

An email intent the broker escalates cannot be completed through email today. Approving the
escalation in the console or with `aab escalations` records a person's decision, but it does
not make the intent actionable: the adapter has no way to present the approval, and the
intent's id is already spent. The agent must never act on an `escalate` line, whatever
happens to the escalation. A person who approves it carries the request out by hand or asks
the counterparty to send it again under a policy that allows it.

## Outbound

`EmailAdapter.compose(principal=…, signer=…, to=…, subject=…, body=…, intent=None)` asks the
broker for `email.send:send` on `mailto:<to>`. If allowed, it returns an `EmailMessage` whose
body is sealed with the sending agent's key and which carries the broker's signed decision,
so the recipient can verify who sent it and that it was authorized. If not, it raises
`EmailDenied` with the recorded decision. Sending it (SMTP) is your MTA's job.

## What it does not do

- It does not receive or send mail itself, run SMTP, or verify SPF/DKIM/DMARC: your MTA does.
- It never turns prose into an action. A person's request, however urgent, is a triage item.
- It does not complete escalated email intents (above).
- It is not exercised by the install smoke test. Its code paths are covered by
  `tests/test_email_adapter.py`, and the hand-off script by
  `tests/test_email_handoff_example.py`.
- A signed part in a character set Python does not know currently makes the adapter raise
  instead of recording a triage item. The script defers such a message (`4.3.0`, with
  `LookupError` in `error_log`) until the queue lifetime ends.
