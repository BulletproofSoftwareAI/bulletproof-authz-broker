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
      "url": "https://broker.example.internal:8440", the broker (PDP); plain http only to loopback
      "token_file": "/etc/aab-email/pep.token",    a PEP token, readable by this user only
      "node_id": "did:key:z6Mk...",                the broker's node id, pinned
      "policy": "/etc/aab-email/policy.yaml",      a policy with the `email` section the broker runs
      "mailboxes": ["ap@example.org"],             the addresses this adapter receives for
      "spool": "/var/spool/aab-email/results.jsonl",
      "outage_journal": "/var/spool/aab-email/outages.jsonl",
      "error_log": "/var/log/aab-email/errors.jsonl",  not beside the spool: see the guide
      "ca_file": "/etc/aab-email/broker-ca.pem",      optional: CA for a private-CA TLS proxy
      "timeout_s": 10.0
    }

Check the broker connection, as the MTA will make it, before wiring the MTA:

    email-handoff.py --check-broker /etc/aab-email/handoff.json

Each message becomes one JSON line in `spool`: a signed intent with the
broker's decision (allow, escalate or deny), or a triage item for a person.
An intent line carries the broker's signed decision in `decision`; the agent
verifies it against the pinned node id before acting, and acts once per
`decision_id`. The receiving agent acts only on `"kind": "intent"` lines whose
`outcome` is `allow`. It never acts on `escalate`: approving the escalation does
not make an email intent actionable. Triage items are never actionable.

Exit status follows sysexits(3), which is what pipe(8) expects. pipe(8) bounces
the message on any status it does not know, so this script returns only these:

    0   the message was handled and its result recorded
    75  EX_TEMPFAIL: try again later. The broker gave no decision for a signed
        intent (4.4.1: unreachable, timed out, or refused this script's token),
        the spool could not be written or the adapter failed (4.3.0), or this
        script's settings are broken (4.3.5). The MTA keeps the message queued
        and retries until its queue lifetime runs out.

pipe(8) logs a limited amount of what the command writes to standard output and
standard error, and reports it in a delivery status notice too. This script writes
one short line to standard output: no exception text, no traceback. Details go to
`error_log`. Only when a decided intent can be written neither to the spool nor to
`error_log` does it add a second line, on standard error, naming the broker's
decision id, so the mail log keeps at least that.
"""

from __future__ import annotations

import dataclasses
import fcntl
import hashlib
import ipaddress
import json
import os
import ssl
import sys
from datetime import datetime, timezone
from email import policy as email_policy
from email.parser import BytesParser
from pathlib import Path
from urllib.parse import urlsplit

EX_OK, EX_TEMPFAIL = 0, 75
MAX_MESSAGE_BYTES = 50_000_000  # the policy's email.max_bytes ceiling; the adapter applies the real limit


def _is_loopback(host: str | None) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host or "").is_loopback
    except ValueError:
        return False


def _settings(path: str) -> dict:
    cfg = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(cfg, dict):
        raise ValueError("the settings file must hold a JSON object")
    for key in ("url", "token_file", "node_id", "policy", "spool"):
        if not isinstance(cfg.get(key), str) or not cfg[key]:
            raise ValueError(f"{key!r} must be a non-empty string")
    for key in ("outage_journal", "error_log", "ca_file"):
        if cfg.get(key) is not None and not (isinstance(cfg[key], str) and cfg[key]):
            raise ValueError(f"{key!r} must be a non-empty string when set")
    mailboxes = cfg.get("mailboxes")
    if not isinstance(mailboxes, list) or not mailboxes or not all(isinstance(m, str) and m for m in mailboxes):
        raise ValueError("'mailboxes' must be a non-empty list of addresses")
    timeout = cfg.get("timeout_s", 10.0)
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not 0 < timeout <= 120:
        raise ValueError("'timeout_s' must be a number of seconds from 0 to 120")
    url = urlsplit(cfg["url"])
    if url.scheme != "https" and not (url.scheme == "http" and _is_loopback(url.hostname)):
        # The PEP token travels in every request: never over plain HTTP across a network.
        raise ValueError("'url' must be https://, or http:// to a loopback address on this host")
    return cfg


def _read_token(path: str) -> str:
    st = os.stat(path)
    if st.st_mode & 0o077:
        raise ValueError(f"{path} is readable by others; chmod 600 it")
    return Path(path).read_text(encoding="utf-8").strip()


def _transport(cfg: dict):
    """The HTTP transport for the broker: the certifi CA bundle, or only ca_file when it is set."""
    import httpx

    verify = ssl.create_default_context(cafile=cfg["ca_file"]) if cfg.get("ca_file") else True
    return httpx.HTTPTransport(verify=verify)


def check_broker(cfg: dict) -> tuple[int, str]:
    """Reach the broker with this script's token and TLS settings, and check it is the pinned node."""
    import httpx

    try:  # the same local problems a delivery reports as settings (4.3.5)
        token, transport = _read_token(cfg["token_file"]), _transport(cfg)
    except Exception as exc:
        return EX_TEMPFAIL, f"4.3.5 email adapter settings: {type(exc).__name__}"
    try:
        with httpx.Client(base_url=cfg["url"].rstrip("/"), transport=transport,
                          headers={"Authorization": f"Bearer {token}"},
                          timeout=float(cfg.get("timeout_s", 10.0))) as client:
            resp = client.get("/v1/whoami")
    except Exception as exc:
        return EX_TEMPFAIL, f"4.4.1 broker not reached: {type(exc).__name__}"
    if resp.status_code in (401, 403):
        return EX_TEMPFAIL, f"4.4.1 broker refused the token (HTTP {resp.status_code})"
    if resp.status_code != 200:
        return EX_TEMPFAIL, f"4.4.1 broker answered HTTP {resp.status_code}"
    try:
        body = resp.json()
    except ValueError:
        body = None
    if not isinstance(body, dict):
        return EX_TEMPFAIL, "4.4.1 the broker's answer is not the expected JSON object"
    if body.get("node_id") != cfg["node_id"]:
        return EX_TEMPFAIL, "4.3.5 the broker's node id is not the node_id in the settings"
    if not isinstance(body.get("roles"), list) or "pep" not in body["roles"]:
        return EX_TEMPFAIL, "4.3.5 the token does not have the pep role"
    return EX_OK, f"broker reachable as {body.get('name')}; node id matches"


def build_adapter(cfg: dict):
    from aab.pep.client import OutageJournal, PepClient
    from aab.pep.email import EmailAdapter
    from aab.policy import load_policy

    if cfg.get("outage_journal"):  # created owner-only before the library appends to it
        os.close(os.open(cfg["outage_journal"], os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600))
    pep = PepClient(
        cfg["url"],
        _read_token(cfg["token_file"]),
        cfg["node_id"],
        timeout_s=float(cfg.get("timeout_s", 10.0)),
        journal=OutageJournal(cfg.get("outage_journal")),
        transport=_transport(cfg),
    )
    adapter = EmailAdapter(pep, load_policy(cfg["policy"]).email, tuple(cfg["mailboxes"]))
    record_requests(adapter)
    return adapter


def record_requests(adapter) -> None:
    """Keep the request the adapter sends the broker, so the spool line can carry it. The broker's signed
    decision holds its digest (request_digest), and the request holds the sender's signed intent, so the
    agent can check every param against the signature instead of trusting the spool."""
    real = adapter.pep.decide

    def decide(req, *args, **kwargs):
        adapter.last_request = json.loads(json.dumps(req, default=str))
        return real(req, *args, **kwargs)

    adapter.pep.decide = decide


def result_record(result, request: dict | None = None) -> dict:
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
            # The broker's signed decision, and the request it decided (with the sender's signed intent), so the
            # agent can check the line against the signature rather than trust the spool.
            "decision": i.decision.raw,
            "request": request,
        }
    return {"received_at": now, "kind": "triage", **dataclasses.asdict(result.triage)}


def append_line(path: str, record: dict) -> None:
    line = (json.dumps(record, sort_keys=True, default=list) + "\n").encode("utf-8")
    fd = os.open(path, os.O_RDWR | os.O_APPEND | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)  # deliveries run in parallel: check the last byte and append as one step
        size = os.fstat(fd).st_size
        if size and os.pread(fd, 1, size - 1) != b"\n":
            # An earlier write was cut short (a full disk): end that fragment so this line stays whole.
            line = b"\n" + line
        view = memoryview(line)
        while view:  # a full disk can take part of a line; never report success on a short write
            written = os.write(fd, view)
            if written <= 0:
                raise OSError("short write")
            view = view[written:]
        os.fsync(fd)
    finally:
        os.close(fd)


def log_error(path: str | None, stage: str, exc: BaseException, record: dict | None = None,
              message: dict | None = None) -> bool:
    """Record why a message was deferred or rejected, for the operator. Never raises; returns whether the entry
    was written. With record, the spool line that could not be written: for a decided intent it is the only
    copy of the broker's decision. With message, which message it was (message_ref), never its body."""
    if not path:
        return False
    entry = {"at": datetime.now(timezone.utc).isoformat(), "stage": stage,
             "error": type(exc).__name__, "detail": str(exc)[:500]}
    if message is not None:
        entry.update(message)
    if record is not None:
        entry["record"] = record
    try:
        append_line(path, entry)
    except Exception:
        return False
    return True


def message_ref(raw: bytes) -> dict:
    """What tells the operator which message this was: its Message-ID and sender as written in the headers
    (unverified, cut to 256 characters), and a sha256 of the bytes the MTA delivered. Never the body."""
    ref: dict = {"message_id": None, "from": None, "sha256": hashlib.sha256(raw).hexdigest()}
    try:
        headers = BytesParser(policy=email_policy.compat32).parsebytes(raw, headersonly=True)
        for key, name in (("message_id", "Message-ID"), ("from", "From")):
            value = headers.get(name)
            if value is not None:
                ref[key] = " ".join(str(value).split())[:256] or None
    except Exception:
        pass
    return ref


def _kept_nowhere(record: dict) -> str | None:
    """The line for standard error when a decided intent reached neither the spool nor error_log: the decision
    id and outcome only, which are short enough for the MTA's log and safe in a delivery status notice."""
    if record.get("kind") != "intent":
        return None
    return f"decision {record.get('decision_id')} ({record.get('outcome')}) was not recorded"


def _error_log_of(path: str) -> str | None:
    """error_log from a settings file that failed its checks, when it can still be read."""
    try:
        value = json.loads(Path(path).read_text(encoding="utf-8")).get("error_log")
    except Exception:
        return None
    return value if isinstance(value, str) and value else None


def handle(raw: bytes, adapter, spool: str, error_log: str | None = None) -> tuple[int, str]:
    """Run one message through the adapter. Returns (exit status, line for the MTA). When a decided intent
    reached neither the spool nor error_log, adapter.kept_nowhere holds a short line for standard error."""
    adapter.last_request = None
    adapter.kept_nowhere = None
    try:
        result = adapter.receive(raw)
    except Exception as exc:
        if type(exc) is not LookupError:
            # Whatever else went wrong, an adapter bug included (KeyError and IndexError are LookupErrors too):
            # defer, never bounce with a traceback, and never drop the message as unreadable.
            log_error(error_log, "receive", exc, message=message_ref(raw))
            return EX_TEMPFAIL, "4.3.0 email adapter error; the message stays queued"
        # A character set Python does not know (codecs raise LookupError itself), which any sender can put in
        # a message: retrying cannot help, and deferring would end in a bounce to a possibly forged sender.
        # Record it, never actionable, with what identifies the message.
        ref = message_ref(raw)
        log_error(error_log, "receive", exc, message=ref)
        record = {"received_at": datetime.now(timezone.utc).isoformat(), "kind": "rejected", "actionable": False,
                  "reason": "the message could not be read (unknown character set)", **ref}
        try:
            append_line(spool, record)
        except Exception as exc2:
            log_error(error_log, "spool", exc2, record)
            return EX_TEMPFAIL, "4.3.0 cannot record the result; the message stays queued"
        return EX_OK, "handled as rejected"
    if result.kind == "intent" and result.intent.decision.fail_closed:
        return EX_TEMPFAIL, "4.4.1 authorization broker gave no decision; try again later"
    record = result_record(result, getattr(adapter, "last_request", None))
    try:
        append_line(spool, record)
    except Exception as exc:
        # The broker has already spent the intent's id: a retry is denied as `message replayed`. Keep the
        # line, with its signed decision, in error_log so the operator can append it to the spool. If that
        # fails too, leave the decision id for the MTA's log: the last trace of the decision on this host.
        if not log_error(error_log, "spool", exc, record):
            adapter.kept_nowhere = _kept_nowhere(record)
        return EX_TEMPFAIL, "4.3.0 cannot record the result; the message stays queued"
    return EX_OK, f"handled as {result.kind}"


def main(argv: list[str]) -> int:
    if len(argv) == 3 and argv[1] == "--check-broker":
        try:
            status, line = check_broker(_settings(argv[2]))
        except Exception as exc:
            status, line = EX_TEMPFAIL, f"4.3.5 email adapter settings: {type(exc).__name__}"
        print(line)
        return status
    if len(argv) != 2:
        print("4.3.5 usage: email-handoff.py [--check-broker] SETTINGS.json < message")
        return EX_TEMPFAIL
    cfg: dict = {}
    try:
        cfg = _settings(argv[1])
        adapter = build_adapter(cfg)
    except Exception as exc:  # any settings problem: keep the mail queued
        log_error(cfg.get("error_log") or _error_log_of(argv[1]), "settings", exc)
        print(f"4.3.5 email adapter settings: {type(exc).__name__}")
        return EX_TEMPFAIL
    try:
        raw = sys.stdin.buffer.read(MAX_MESSAGE_BYTES + 1)
    except Exception as exc:
        log_error(cfg.get("error_log"), "read", exc)
        print("4.3.0 cannot read the message; it stays queued")
        return EX_TEMPFAIL
    status, line = handle(raw, adapter, cfg["spool"], cfg.get("error_log"))
    print(line, flush=True)  # first: pipe(8) takes the status code from the start of the output
    if getattr(adapter, "kept_nowhere", None):
        print(adapter.kept_nowhere, file=sys.stderr, flush=True)
    return status


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
