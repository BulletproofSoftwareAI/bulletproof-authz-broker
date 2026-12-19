#!/usr/bin/env python3
"""Hand one message from your MTA to the email adapter, then record what it decided.

An example for running the email adapter standalone, beside an organization's
mail server (docs/EMAIL-ADAPTER.md). Your MTA delivers each message for the
adapter's mailboxes to this script on standard input, for example through a
Postfix pipe(8) transport:

    email-handoff.py /etc/aab-email/handoff.json < message.eml

The script reads its settings from the JSON file named on the command line,
because an MTA usually starts delivery commands with an empty environment
(Postfix passes only `export_environment`):

    {
      "url": "http://127.0.0.1:8440",          the broker (PDP)
      "token_file": "/etc/aab-email/pep.token", a PEP token, readable by this user only
      "node_id": "did:key:z6Mk...",             the broker's node id, pinned
      "policy": "/etc/aab-email/policy.yaml",   a policy with the `email` section the broker runs
      "mailboxes": ["ap@example.org"],          the addresses this adapter receives for
      "spool": "/var/spool/aab-email/results.jsonl",
      "outage_journal": "/var/spool/aab-email/outages.jsonl",
      "timeout_s": 2.0
    }

Each message becomes one JSON line in `spool`: a signed intent with the
broker's decision (allow, escalate or deny), or a triage item for a person.
The receiving agent acts only on `"kind": "intent"` lines whose `outcome` is
`allow`; escalations wait for the human decision the broker opened. Triage items
are never actionable.

Exit status follows sysexits(3), which is what pipe(8) expects:

    0   the message was handled and its result recorded
    75  EX_TEMPFAIL: try again later. The broker could not be reached for a
        signed intent (the adapter fails closed, so delivering now would lose
        an intent that might be allowed), or the spool could not be written,
        or this script's settings are broken. The MTA keeps the message queued.
        Keep the MTA's retry time inside the policy's email.replay_window_s,
        after which the intent expires and is refused anyway.

Standard output starts with an RFC 3463 status code on failure, which Postfix
reports in place of the exit status.
"""

from __future__ import annotations

import dataclasses
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

EX_OK, EX_TEMPFAIL = 0, 75
MAX_MESSAGE_BYTES = 50_000_000  # the policy's email.max_bytes ceiling; the adapter applies the real limit


def _settings(path: str) -> dict:
    cfg = json.loads(Path(path).read_text(encoding="utf-8"))
    for key in ("url", "token_file", "node_id", "policy", "mailboxes", "spool"):
        if key not in cfg:
            raise ValueError(f"{path}: missing {key!r}")
    if not isinstance(cfg["mailboxes"], list) or not cfg["mailboxes"]:
        raise ValueError(f"{path}: mailboxes must be a non-empty list")
    return cfg


def _read_token(path: str) -> str:
    st = os.stat(path)
    if st.st_mode & 0o077:
        raise ValueError(f"{path} is readable by others; chmod 600 it")
    return Path(path).read_text(encoding="utf-8").strip()


def build_adapter(cfg: dict):
    from aab.pep.client import OutageJournal, PepClient
    from aab.pep.email import EmailAdapter
    from aab.policy import load_policy

    pep = PepClient(
        cfg["url"],
        _read_token(cfg["token_file"]),
        cfg["node_id"],
        timeout_s=float(cfg.get("timeout_s", 2.0)),
        journal=OutageJournal(cfg.get("outage_journal")),
    )
    return EmailAdapter(pep, load_policy(cfg["policy"]).email, tuple(cfg["mailboxes"]))


def result_record(result) -> dict:
    """The JSON line for one InboundResult."""
    now = datetime.now(timezone.utc).isoformat()
    if result.kind == "intent":
        i = result.intent
        return {
            "received_at": now,
            "kind": "intent",
            "outcome": i.outcome,
            "reason": i.decision.reason,
            "decision_id": i.decision.decision_id,
            "escalation_id": i.decision.escalation_id,
            "intent_type": i.intent_type,
            "params": i.params,
            "sender": i.sender,
            "sender_did": i.sender_did,
            "message_id": i.message_id,
        }
    return {"received_at": now, "kind": "triage", **dataclasses.asdict(result.triage)}


def append_line(path: str, record: dict) -> None:
    line = (json.dumps(record, sort_keys=True, default=list) + "\n").encode("utf-8")
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    try:
        os.write(fd, line)
        os.fsync(fd)
    finally:
        os.close(fd)


def handle(raw: bytes, adapter, spool: str) -> tuple[int, str]:
    """Run one message through the adapter. Returns (exit status, line for the MTA)."""
    result = adapter.receive(raw)
    if result.kind == "intent" and result.intent.decision.fail_closed:
        return EX_TEMPFAIL, "4.4.1 authorization broker unavailable; try again later"
    try:
        append_line(spool, result_record(result))
    except OSError as exc:
        return EX_TEMPFAIL, f"4.3.0 cannot record the result: {exc.strerror}"
    return EX_OK, f"handled as {result.kind}"


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("4.3.5 usage: email-handoff.py SETTINGS.json < message")
        return EX_TEMPFAIL
    try:
        cfg = _settings(argv[1])
        adapter = build_adapter(cfg)
    except Exception as exc:  # any settings problem: keep the mail queued, say why
        print(f"4.3.5 email adapter settings: {type(exc).__name__}: {exc}")
        return EX_TEMPFAIL
    raw = sys.stdin.buffer.read(MAX_MESSAGE_BYTES + 1)
    status, line = handle(raw, adapter, cfg["spool"])
    print(line)
    return status


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
