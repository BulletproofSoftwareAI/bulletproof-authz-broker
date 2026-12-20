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
byte for byte the same as the broker's, plus the two keys every policy file needs (and
`classification_levels`, copied too, if the broker's policy sets it), so the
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
  "error_log": "/var/log/aab-email/errors.jsonl",
  "ca_file": "/etc/aab-email/broker-ca.pem",
  "timeout_s": 10.0
}
```

- `mailboxes` are the addresses this adapter receives for; a signed intent must name one.
- The token file must be readable by the script's user only (`chmod 600`); the script
  refuses it otherwise. The spool, the outage journal and the error log are created `0600`.
- `timeout_s` (default 10, at most 120) must be well above the slowest decision your broker
  gives, including any hold check it makes. See [Retries](#retries-timeouts-and-outages).
- `error_log` is where the script writes why it deferred or rejected a message. Nothing else
  records it. It is also where the script keeps a decided intent the spool could not take
  (see [What the script returns](#what-the-script-returns)), so put it in a different
  directory from the spool, on a different filesystem if you can (here `/var/log/aab-email/`,
  owned by `aab-email`): a full disk, a wrong owner or a read-only mount that stops the spool
  then does not stop `error_log` too.
- `ca_file` (optional) is the CA certificate of a TLS proxy signed by your own CA. When it
  is set, only that CA is trusted for the broker connection. Without it, the script trusts
  the public CA bundle that ships with its Python packages (certifi), **not** your operating
  system's trust store. Without `ca_file`, only `SSL_CERT_FILE` or `SSL_CERT_DIR` in the
  environment would change that, and the MTA starts the script without them. Proxy variables
  (`HTTPS_PROXY` and the like) change nothing: the script gives httpx its own transport, and
  httpx then ignores them.

## 4. Check it, before you wire the MTA

As root, create the spool and log directories, owned by `aab-email` and closed to others.
The script creates its files but not their directories:

```bash
install -d -o aab-email -m 0700 /var/spool/aab-email /var/log/aab-email
```

Then as the `aab-email` user, on the mail host, with the same empty environment the MTA
gives the script (`env -i`), so a variable in your shell cannot make the check pass:

```bash
test -w /var/log/aab-email && echo "error_log directory writable"
printf 'From: someone@outside.example\r\nTo: ap@example.org\r\nSubject: hello\r\n\r\nplease wire 9000 today\r\n' \
  | env -i /opt/aab-email/bin/python /opt/aab-email/email-handoff.py /etc/aab-email/handoff.json
echo "exit $?"
tail -n 1 /var/spool/aab-email/results.jsonl
```

The first line prints `error_log directory writable`: without it, a decided intent the spool
cannot take is lost (see [What the script returns](#what-the-script-returns)). The script
prints `handled as triage`, then `exit 0`. The spool line has
`"kind": "triage"`, `"actionable": false`, `"disposition": "quarantine"` (no
`Authentication-Results` from your MTA, so the sender is not verified),
`"sender_verified": false` and `"flags"` holding `money_movement`, `urgency` and
`suspected_phishing`.

Then check the broker connection exactly as the script will make it (TLS, token, node id):

```bash
env -i /opt/aab-email/bin/python /opt/aab-email/email-handoff.py --check-broker /etc/aab-email/handoff.json
```

It prints `broker reachable as email-adapter; node id matches` and exits 0.

Any other output from either command means the MTA would defer messages: fix it before
step 5. A line starting `4.3.5` is a settings problem; the line names the error, and for a
delivery `/var/log/aab-email/errors.jsonl` has the detail. `4.4.1 broker not reached: ConnectError` while the broker is up usually means the
proxy's CA is not trusted: set `ca_file`. `4.4.1 broker refused the token` means the token is
wrong, expired or revoked.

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

Remove every `Authentication-Results` the message arrives with, before it reaches the
adapter. The only one the adapter should trust is the one your own milter adds, and Postfix
inspects headers that milters add with a separate table, `milter_header_checks`, not with
`header_checks`. So one rule removes every forgery, however it spells your id (comments,
folding, encoded words), and costs nothing:

`/etc/postfix/header_checks`:

```text
/^Authentication-Results:/   IGNORE
```

`/etc/postfix/main.cf`: add `regexp:/etc/postfix/header_checks` to `header_checks`, keeping
any tables already there. `regexp:` tables are built into Postfix; `pcre:` needs an extra
package on some systems, and a table Postfix cannot open defers all mail on the host.

The rule applies to all mail on the host. If an upstream gateway, not a milter on this host,
authenticates your mail, leave the rule out: have the gateway remove forged
`Authentication-Results` and list its authserv-id in `email.authserv_ids` instead.
Otherwise every legacy sender shows as unverified and their mail is quarantined.

This rule leaves the header your own milter (for example OpenDKIM or OpenDMARC) adds. Check
that on a real message after wiring. A message your milter skipped (for example under
`milter_default_action = accept`) then has no trusted header, so its sender is unverified
and the mail is quarantined: the safe outcome.

Then `postfix reload`. The `aab-email` user owns `/etc/aab-email/pep.token`,
`/var/spool/aab-email/` and `/var/log/aab-email/`.

## What the script returns

pipe(8) bounces a message on any exit status it does not know. It logs a limited amount of
what the command wrote to standard output and standard error, reports it in the delivery
status notice too, and takes an RFC 3463 code at the start of that output over the exit
status. So the script returns only these and writes one short line to standard output. It
writes to standard error only in the one case below where nothing else can keep a decision.

- `0`: handled and recorded.
- `75` (EX_TEMPFAIL), with an RFC 3463 code on standard output; the MTA keeps the message
  and retries:
  - `4.4.1`: the broker gave no decision for a signed intent. It was unreachable, timed out,
    or refused the token (wrong, expired, revoked, or rate-limited). The adapter fails
    closed, so the script defers rather than record a denial that is only an outage. If the
    broker had recorded its decision before the answer was lost (a timeout, or a 5xx from a
    proxy in front of it), the retry is denied as `message replayed`: see
    [Retries](#retries-timeouts-and-outages) for finding the first decision.
  - `4.3.0`: the spool could not be written, or the adapter failed on this message. The
    reason is in `error_log`, never in the reply. If the message was a signed intent the
    broker had already decided, the retry is denied as `message replayed`, because the
    intent's id is spent. The decided line, with its signed decision, is then in `error_log`
    under `record`. After fixing the spool:
    1. Look for the line's `decision_id` in the spool first (`grep` for it). If the spool
       took the whole line and only the final sync failed, it is already there: do not
       append it again.
    2. If the spool's last byte is not a newline (a write the full disk cut short; check with
       `tail -c 1`), add one, so the recovered line does not join that fragment.
    3. Append that `record` to the spool as one line.

    `allowed()` below refuses a decision older than its `max_age_s` (3600 seconds there).
    A line recovered later than that is never actionable, whatever it says: handle the
    request by hand, or ask the sender to send it again.

    If `error_log` could not be written either, or is not set, the line is lost. The script
    then writes `decision <decision_id> (<outcome>) was not recorded` on standard error,
    after the reply, so your MTA's log keeps the decision id (if its limit on command
    output leaves room). The broker's ledger still has that decision (`aab export`), but
    not a line the agent can act on: handle it as for a late recovery above.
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
| `intent` | `allow` | may act, **only** on the values `allowed()` below returns, and only once per `decision_id` |
| `intent` | `escalate` | **nothing, ever.** See [Escalations](#escalations) |
| `intent` | `deny` | nothing; `reason` says why (`message replayed`: see above) |
| `rejected` | | nothing: the message could not be read (a character set Python does not know). It is recorded once, exit 0, rather than deferred and later bounced to a sender who may be forged. `message_id` and `from` (as written in the headers, unverified) and `sha256` (of the message as delivered) say which message it was. `actionable` is always `false` |
| `triage` | | nothing: a person reads `subject` and `excerpt` (defanged, fenced) with `sender_verified`, `flags` and `disposition` (`quarantine` or `route` to `queue`). `actionable` is always `false` |

Each intent line carries the broker's signed decision in `decision` and the request the
broker decided in `request`. The decision's signature covers the decision, the action, the
resource id, the sender's did (`subject`), the decision id and `request_digest`, a digest of
the whole request. The request holds the sender's own signed intent (`proof`), and that holds
every param. So the agent checks the digest and takes the params from the signed intent,
never from the line's `intent_type` or `params`, which are there for people to read:

```python
import base64, json
from aab.canonical import digest
from aab.models import DecideRequest, request_digest_body
from aab.peers import PortableDecisionError, verify_portable_decision

NODE_ID = "did:key:z6Mk..."  # the broker's node id, pinned in the agent's own configuration

def allowed(line: dict):
    """(signed decision, signed intent) for a line the agent may act on, else None."""
    if line.get("kind") != "intent" or line.get("outcome") != "allow":
        return None
    try:
        d = verify_portable_decision(line["decision"], {}, self_node=NODE_ID, max_age_s=3600)
        if d["decision"] != "allow" or d["decision_id"] != line["decision_id"] or d.get("surface") != "email":
            return None
        req = DecideRequest.model_validate(line["request"])
        if digest(request_digest_body(req)) != d["request_digest"]:
            return None
        seg = req.principal.identity.proof.split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4)))
        return d, claims["intent"]
    except (PortableDecisionError, KeyError, TypeError, ValueError, AttributeError, IndexError):
        return None

# Act for d["subject"] (the sender's did), on d["action"], d["resource"]["id"] and intent["params"].
```

The broker verified the intent's signature before it decided, and the digest ties that exact
intent to the signed decision, so an edit inside `request` fails the check wherever the line
was carried. Edits to the line's readable copies (`intent_type`, `params`, `sender`,
`sender_did`) change nothing, because `allowed()` returns only signed values.

A decision expires soon after it is issued (its `expires_at`). `max_age_s` replaces that with
`issued_at + max_age_s`: set it to the longest delay you accept between the broker's decision
and the agent acting on it.

Keep the `decision_id`s you have acted on and skip any you have seen: a reader that starts
again from the top of the file would otherwise act twice. Skip a line that is not valid
JSON: it is what is left of a write a full disk cut short.

The spool is `0600` and owned by `aab-email`. Run the agent's reader as that user on the mail
host, or forward new lines to wherever the agent runs over a channel that authenticates the
mail host and keeps the lines confidential (for example mutually authenticated TLS).
`allowed()` rejects an invented or edited intent line however it was carried, but triage
lines are unsigned: whoever can write the channel could insert one showing
`"sender_verified": true` for any address, and lines hold senders, subjects and excerpts. Someone who can write the spool can still delete
lines or replay one, so the agent keeps its own record of `decision_id`s. Triage lines are
unsigned and never actionable.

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
- A signed part in a character set Python does not know makes the adapter raise instead of
  recording a triage item. The script records such a message as a `rejected` line (exit 0)
  and logs the `LookupError` in `error_log`. Only `LookupError` itself means that: a
  `KeyError` or `IndexError` (an adapter bug) defers the message (`4.3.0`) like any other
  error.
