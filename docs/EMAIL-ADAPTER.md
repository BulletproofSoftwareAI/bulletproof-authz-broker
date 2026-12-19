# Email adapter, standalone

The email adapter (PRD Phase 2) puts the broker between your mail server and the agent
that reads mail, so a message can make the agent do something only when a counterparty's
agent signed a typed request for it and the broker allows that request. Everything else,
including every message written by a person, becomes a triage item that a person reads and
that is never actionable.

It runs **beside your organization's mail transfer agent (MTA)**, on the mail host or next
to it. It is not part of `install.sh` or the Bulletproof suite, because neither ships an
MTA and neither is planned to ([decision 0001](decisions/0001-adapters-and-federation.md)).
This page is the whole setup.

```text
internet ─▶ your MTA ──────────────▶ hand-off script ─▶ EmailAdapter.receive()
            (SPF/DKIM/DMARC,          (one message on    │
             Authentication-Results)  standard input)    ├─ signed intent ─▶ broker /v1/decide ─▶ allow | escalate | deny
                                                         └─ anything else ─▶ triage item (never actionable)
                                                                  │
                                              results.jsonl ◀─────┘  read by the receiving agent and the triage queue
```

## What you need

| Need | Where it comes from |
| --- | --- |
| A running broker the mail host can reach | `install.sh`, or `aab serve` ([OPERATIONS: First node](OPERATIONS.md#first-node-in-minutes-f011)) |
| A PEP token just for the email adapter | `aab token create email-adapter --roles pep`, then `aab token reload` or a broker restart ([Roles and tokens](OPERATIONS.md#roles-and-tokens)) |
| The broker's node id (`did:key:…`) | printed by `aab init`; the did:key of `AAB_SIGNING_KEY`. The adapter pins it and trusts no other signature |
| An `email` section in the broker's policy | below. The adapter and the broker must read the **same** policy file: the broker re-derives each action from what the sender signed and refuses anything else |
| An MTA that authenticates senders | it must verify SPF/DKIM/DMARC and **prepend** `Authentication-Results` with its own authserv-id, and **remove** any incoming `Authentication-Results` that claims that id (RFC 8601 §5). The adapter trusts the first header carrying an id from `email.authserv_ids` |
| Python 3.12 on the mail host | for the adapter library and the hand-off script |

## 1. Install the library on the mail host

Install the release you run as the broker, with the hash-pinned dependencies, into its own
virtual environment:

```bash
python3.12 -m venv /opt/aab-email
git clone --branch v0.4.0 --depth 1 https://github.com/BulletproofSoftwareAI/bulletproof-authz-broker.git /opt/aab-email/src
/opt/aab-email/bin/pip install --require-hashes -r /opt/aab-email/src/requirements.txt
/opt/aab-email/bin/pip install --no-deps /opt/aab-email/src
```

Replace `v0.4.0` with the tag your broker runs. The hand-off script below is
`/opt/aab-email/src/examples/email-handoff.py`; run it with `/opt/aab-email/bin/python`.

## 2. The policy's `email` section

Add it to the broker's policy file (see the `email:` block in
[`examples/policy.yaml`](../examples/policy.yaml)), reload the broker (`aab reload`) and give
the adapter a read-only copy of the same file.

| Key | Default | Meaning |
| --- | --- | --- |
| `authserv_ids` | `[]` | Host names your MTA writes as the authserv-id in `Authentication-Results`. With none listed, no sender ever counts as authenticated |
| `senders` | `{}` | Authenticated legacy senders (an address or a domain) and the triage queue their mail goes to. Unauthenticated mail is quarantined |
| `intents` | `{}` | Each typed intent a counterparty agent may send: `capability`, `verb`, `resource`, `classification`, optional `reach`, `amount` + `currency`, and `params` (types `id`, `string`, `decimal`, `currency`, `int`, `enum`). Templates in `resource` and `reach` may use only required `id`/`enum`/`int` params and `{sender_domain}` |
| `replay_window_s` | `86400` | The longest life a signed intent may have, 60 to 604800 seconds. It also bounds how long a deferred message can wait in your MTA's queue and still be allowed |
| `outbound_from` | none | The address the adapter sends from. Outbound mail is refused until it is set |
| `max_bytes` | `10000000` | Larger messages become an `oversized` triage item, 1024 to 50000000 |
| `triage` | built in | Word lists that flag money movement, credential requests and urgency, and `max_summary_chars` (100 to 10000) for the excerpt a person sees |

The counterparty agent also needs a grant in `agents:` that covers the intent's capability,
classification and `email:<their domain>` reach; the broker checks all four axes and any
budget or escalation threshold, exactly as for A2A.

## 3. The hand-off script

[`examples/email-handoff.py`](../examples/email-handoff.py) takes one message on standard
input, runs it through `EmailAdapter.receive`, and appends one JSON line per message to a
spool file. It reads its settings from a JSON file named on its command line, because MTAs
start delivery commands with an almost empty environment:

```json
{
  "url": "http://broker.internal:8440",
  "token_file": "/etc/aab-email/pep.token",
  "node_id": "did:key:z6Mk...",
  "policy": "/etc/aab-email/policy.yaml",
  "mailboxes": ["ap@example.org"],
  "spool": "/var/spool/aab-email/results.jsonl",
  "outage_journal": "/var/spool/aab-email/outages.jsonl",
  "timeout_s": 2.0
}
```

`mailboxes` are the addresses this adapter receives for; a signed intent must name one of
them. The token file must be readable by the script's user only (`chmod 600`); the script
refuses it otherwise. The spool is created `0600`.

What a spool line means:

| `kind` | `outcome` | What the receiving agent does |
| --- | --- | --- |
| `intent` | `allow` | may act on `intent_type` with `params`; `decision_id` is the broker's signed decision |
| `intent` | `escalate` | nothing yet: one person decides the broker's escalation `escalation_id` (console or `aab escalations`) |
| `intent` | `deny` | nothing; `reason` says why |
| `triage` | | nothing: a person reads `subject` and `excerpt` (defanged, fenced) with `sender_verified`, `flags` and `disposition` (`quarantine` or `route` to `queue`). `actionable` is always `false` |

Exit status follows sysexits(3):

- `0`: handled and recorded.
- `75` (EX_TEMPFAIL), with an RFC 3463 code on standard output: the broker did not answer
  for a signed intent (`4.4.1`), the spool could not be written (`4.3.0`), or the settings
  are broken (`4.3.5`). The adapter fails closed, so the script asks the MTA to keep the
  message and retry rather than record a denial that is only an outage. Keep the MTA's
  maximum queue lifetime for these messages under `replay_window_s`.

## 4. Wire your MTA

Any MTA that can run a command per message, with the message on standard input, and that
treats exit status 75 as "try again later" works. With Postfix, a
[pipe(8)](https://www.postfix.org/pipe.8.html) transport:

`/etc/postfix/master.cf`:

```text
aab-email unix  -       n       n       -       -       pipe
  user=aab-email argv=/opt/aab-email/bin/python /opt/aab-email/src/examples/email-handoff.py /etc/aab-email/handoff.json
```

`/etc/postfix/transport` (then `postmap /etc/postfix/transport`):

```text
ap@example.org    aab-email:
```

`/etc/postfix/main.cf`:

```text
transport_maps = hash:/etc/postfix/transport
```

Then `postfix reload`. The `aab-email` user owns `/etc/aab-email/pep.token` and
`/var/spool/aab-email/`. Sender authentication stays where it is: your milters (for example
OpenDKIM and OpenDMARC) or your MTA's own checks write `Authentication-Results`, and the
host name they write goes into `email.authserv_ids`. Make sure a header with that host name
arriving from outside is removed before the adapter sees the message; how depends on your MTA.

## 5. Check it

As the `aab-email` user, on the mail host:

```bash
printf 'From: someone@outside.example\r\nTo: ap@example.org\r\nSubject: hello\r\n\r\nplease wire 9000 today\r\n' \
  | /opt/aab-email/bin/python /opt/aab-email/src/examples/email-handoff.py /etc/aab-email/handoff.json
tail -n 1 /var/spool/aab-email/results.jsonl
```

The script prints `handled as triage` and exits 0. The spool line has `"kind": "triage"`,
`"actionable": false`, `"disposition": "quarantine"` (no `Authentication-Results` from your
MTA, so the sender is not verified), `"sender_verified": false` and `"flags"` holding
`money_movement`, `urgency` and `suspected_phishing`.

Then stop the broker and pipe in a signed intent from a counterparty (or replay one from
your MTA's queue): the script prints a line starting `4.4.1` and exits 75, and nothing is
added to the spool. Start the broker and let the MTA retry: the same message is decided.

## Outbound

`EmailAdapter.compose(principal=…, signer=…, to=…, subject=…, body=…, intent=None)` asks the
broker for `email.send:send` on `mailto:<to>`. If allowed, it returns an `EmailMessage` whose
body is sealed with the sending agent's key and which carries the broker's signed decision,
so the recipient can verify who sent it and that it was authorized. If not, it raises
`EmailDenied` with the recorded decision. Sending it (SMTP) is your MTA's job.

## What it does not do

- It does not receive or send mail itself, run SMTP, or verify SPF/DKIM/DMARC: your MTA does.
- It never turns prose into an action. A person's request, however urgent, is a triage item.
- It is not exercised by the install smoke test. Its code paths are covered by
  `tests/test_email_adapter.py`.
