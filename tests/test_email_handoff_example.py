"""Run examples/email-handoff.py against the real adapter and a real plane."""

import importlib.util
import io
import json
import os
import ssl
import subprocess
import sys
import types
from pathlib import Path

import httpx

import test_email_adapter as T

REPO = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("handoff", REPO / "examples" / "email-handoff.py")
H = importlib.util.module_from_spec(spec)
spec.loader.exec_module(H)

world = T.world.__wrapped__ if hasattr(T.world, "__wrapped__") else T.world


def lines(p):
    return [json.loads(x) for x in Path(p).read_text().splitlines()]


def test_allow_escalate_triage(tmp_path):
    w = world(tmp_path)
    spool = tmp_path / "results.jsonl"
    ours = w["ours"]
    assert H.handle(T.delivered(w["send"]()), ours, str(spool)) == (0, "handled as intent")
    assert H.handle(T.delivered(w["send"](amount="700.00", invoice="INV-8")), ours, str(spool))[0] == 0
    legacy = T.legacy("ceo@ours-example.com", "urgent wire", "please wire 9000 today")
    assert H.handle(legacy, ours, str(spool)) == (0, "handled as triage")
    recs = lines(spool)
    assert [r["kind"] for r in recs] == ["intent", "intent", "triage"]
    assert recs[0]["outcome"] == "allow" and recs[0]["params"]["invoice_id"] == "INV-7"
    assert recs[1]["outcome"] == "escalate" and recs[1]["escalation_id"]
    assert recs[2]["actionable"] is False and recs[2]["disposition"] == "quarantine"
    assert oct(spool.stat().st_mode & 0o777) == "0o600"


def test_broker_down_defers_and_records_nothing(tmp_path):
    w = world(tmp_path)
    msg = T.delivered(w["send"]())
    down = T.PepClient("http://pdp", "t", w["oplane"].node_id,
                       transport=httpx.MockTransport(lambda r: (_ for _ in ()).throw(httpx.ConnectError("down"))),
                       journal=T.OutageJournal(tmp_path / "o2.jsonl"))
    adapter = T.EmailAdapter(down, w["oplane"].policy.email, (T.MAILBOX,), clock=lambda: w["clock"]["t"].timestamp())
    spool = tmp_path / "r.jsonl"
    status, line = H.handle(msg, adapter, str(spool))
    assert status == 75 and line.startswith("4.4.1")
    assert not spool.exists()
    # and once the broker is back, the same message is allowed: deferring lost nothing
    assert H.handle(msg, w["ours"], str(spool)) == (0, "handled as intent")
    assert lines(spool)[0]["outcome"] == "allow"


def test_unwritable_spool_defers(tmp_path):
    w = world(tmp_path)
    status, line = H.handle(T.legacy("a@b.example", "hi", "hello"), w["ours"], str(tmp_path / "nodir" / "r.jsonl"))
    assert status == 75 and line.startswith("4.3.0")


def test_main_with_bad_settings_defers(tmp_path):
    cfg = tmp_path / "handoff.json"
    cfg.write_text(json.dumps({"url": "http://127.0.0.1:9"}))
    r = subprocess.run([sys.executable, str(REPO / "examples" / "email-handoff.py"), str(cfg)], input=b"x",
                       capture_output=True)
    assert r.returncode == 75 and r.stdout.startswith(b"4.3.5"), r


def test_main_end_to_end_settings(tmp_path):
    """Settings file + token file + policy file -> adapter built for real (no network needed to build)."""
    w = world(tmp_path)
    tok = tmp_path / "pep.token"
    tok.write_text("t\n")
    os.chmod(tok, 0o600)
    cfg = {"url": "http://127.0.0.1:9", "token_file": str(tok), "node_id": w["oplane"].node_id,
           "policy": str(tmp_path / "ours" / "policy.yaml"), "mailboxes": [T.MAILBOX],
           "spool": str(tmp_path / "s.jsonl"), "outage_journal": str(tmp_path / "out.jsonl"), "timeout_s": 0.2}
    (tmp_path / "h.json").write_text(json.dumps(cfg))
    adapter = H.build_adapter(H._settings(str(tmp_path / "h.json")))
    assert adapter.mailboxes == frozenset({T.MAILBOX})
    os.chmod(tok, 0o644)
    try:
        H.build_adapter(H._settings(str(tmp_path / "h.json")))
        raise AssertionError("a world-readable token must be refused")
    except ValueError as exc:
        assert "chmod 600" in str(exc)
    # main() with an EMPTY environment (as Postfix runs it): settings come from the file only
    os.chmod(tok, 0o600)
    r = subprocess.run([sys.executable, str(REPO / "examples" / "email-handoff.py"), str(tmp_path / "h.json")],
                       input=T.legacy("a@b.example", "hi", "hello"), capture_output=True, env={})
    assert r.returncode == 0 and r.stdout == b"handled as triage\n", r
    assert lines(tmp_path / "s.jsonl")[0]["kind"] == "triage"


# ---------- signed decisions, crashes, settings ----------

def test_spool_intent_line_carries_a_decision_the_agent_can_verify(tmp_path):
    from datetime import datetime, timedelta
    from aab.peers import PortableDecisionError, verify_portable_decision
    w = world(tmp_path)
    spool = tmp_path / "r.jsonl"
    assert H.handle(T.delivered(w["send"]()), w["ours"], str(spool))[0] == 0
    rec = lines(spool)[0]
    d = rec["decision"]
    assert d["decision_id"] == rec["decision_id"] and d["decision"] == "allow"
    assert d["subject"] == rec["sender_did"]  # the guide's allowed() compares these
    later = datetime.fromisoformat(d["issued_at"]) + timedelta(hours=1)
    assert verify_portable_decision(d, {}, later, self_node=w["oplane"].node_id, max_age_s=86400)["decision"] == "allow"
    forged = dict(d, decision="allow", reason="forged", decision_id="x")
    try:
        verify_portable_decision(forged, {}, later, self_node=w["oplane"].node_id, max_age_s=86400)
        raise AssertionError("a line edited in the spool must not verify")
    except PortableDecisionError:
        pass


class Boom:
    def __init__(self, exc=None):
        self.exc = exc or RuntimeError("internal failure /opt/secret/path.py line 365")

    def receive(self, raw):
        raise self.exc


def test_an_adapter_crash_defers_without_detail_and_logs_it(tmp_path):
    spool, err = tmp_path / "r.jsonl", tmp_path / "errors.jsonl"
    status, line = H.handle(b"x", Boom(), str(spool), str(err))
    assert status == 75 and line == "4.3.0 email adapter error; the message stays queued"
    assert not spool.exists()
    logged = lines(err)[0]
    assert logged["stage"] == "receive" and logged["error"] == "RuntimeError"


def test_an_unknown_charset_is_recorded_once_as_rejected_not_deferred(tmp_path):
    spool, err = tmp_path / "r.jsonl", tmp_path / "errors.jsonl"
    status, line = H.handle(b"x", Boom(LookupError("unknown encoding: x-bogus")), str(spool), str(err))
    assert (status, line) == (0, "handled as rejected")
    rec = lines(spool)[0]
    assert rec["kind"] == "rejected" and rec["actionable"] is False
    assert lines(err)[0]["error"] == "LookupError"


def test_a_real_unknown_charset_is_rejected_with_what_identifies_the_message(tmp_path):
    import hashlib
    w = world(tmp_path)
    msg = w["send"]()
    for part in msg.walk():
        if part.get_content_type() == "text/plain":
            part.set_param("charset", "x-bogus")
    raw = T.delivered(msg)
    spool, err = tmp_path / "r.jsonl", tmp_path / "errors.jsonl"
    assert H.handle(raw, w["ours"], str(spool), str(err)) == (0, "handled as rejected")
    rec = lines(spool)[0]
    assert rec["kind"] == "rejected" and rec["actionable"] is False
    assert rec["message_id"] == msg["Message-ID"] and rec["sha256"] == hashlib.sha256(raw).hexdigest()
    assert rec["from"] == msg["From"]
    logged = lines(err)[0]
    assert logged["error"] == "LookupError" and logged["message_id"] == msg["Message-ID"]
    assert logged["sha256"] == rec["sha256"]
    # neither file holds the body or the PEP token
    body = msg.get_body(preferencelist=("plain",)).get_payload(decode=True).strip()
    for f in (spool, err):
        text = f.read_bytes()
        assert body not in text and b"Bearer" not in text


def test_an_adapter_keyerror_or_indexerror_is_deferred_not_rejected(tmp_path):
    for exc in (KeyError("decision"), IndexError("list index out of range")):
        spool, err = tmp_path / f"r-{type(exc).__name__}.jsonl", tmp_path / f"e-{type(exc).__name__}.jsonl"
        raw = T.legacy("a@b.example", "hi", "hello")
        status, line = H.handle(raw, Boom(exc), str(spool), str(err))
        assert (status, line) == (75, "4.3.0 email adapter error; the message stays queued"), exc
        assert not spool.exists()
        logged = lines(err)[0]
        assert logged["error"] == type(exc).__name__ and logged["message_id"].startswith("<m")


def test_an_append_after_a_cut_line_starts_a_new_line(tmp_path):
    spool = tmp_path / "r.jsonl"
    spool.write_bytes(b'{"kind": "intent", "decis')  # what a full disk left of an earlier line
    H.append_line(str(spool), {"kind": "triage", "n": 1})
    H.append_line(str(spool), {"kind": "triage", "n": 2})
    text = spool.read_text().splitlines()
    assert text[0] == '{"kind": "intent", "decis'
    assert [json.loads(x) for x in text[1:]] == [{"kind": "triage", "n": 1}, {"kind": "triage", "n": 2}]


def test_a_decided_intent_kept_nowhere_leaves_its_decision_id_on_stderr_after_the_status(tmp_path, monkeypatch,
                                                                                        capsys):
    w = world(tmp_path)
    H.record_requests(w["ours"])
    msg = T.delivered(w["send"]())
    nodir = tmp_path / "nodir"
    status, line = H.handle(msg, w["ours"], str(nodir / "r.jsonl"), str(nodir / "errors.jsonl"))
    assert status == 75 and line.startswith("4.3.0")
    kept = w["ours"].kept_nowhere
    assert kept.startswith("decision ") and kept.endswith("(allow) was not recorded")
    decision_id = kept.split()[1]
    assert w["oplane"].ledger.get(decision_id)["decision"] == "allow"  # the broker's ledger still has it
    # main() prints the status line first (pipe(8) reads the code from the start), then the decision id
    cfg = _cfg(tmp_path, spool=str(nodir / "r.jsonl"), error_log=str(nodir / "errors.jsonl"))
    monkeypatch.setattr(H, "build_adapter", lambda c: w["ours"])
    second = T.delivered(w["send"](invoice="INV-9"))
    monkeypatch.setattr(H.sys, "stdin", types.SimpleNamespace(buffer=io.BytesIO(second)))
    assert H.main(["email-handoff.py", cfg]) == 75
    out = capsys.readouterr()
    assert out.out == "4.3.0 cannot record the result; the message stays queued\n"
    assert out.err.startswith("decision ") and out.err.endswith(" was not recorded\n") and "Bearer" not in out.err
    # with error_log writable, nothing goes to stderr: the line is kept there
    H.handle(T.delivered(w["send"](invoice="INV-10")), w["ours"], str(nodir / "r.jsonl"), str(tmp_path / "e.jsonl"))
    assert w["ours"].kept_nowhere is None and lines(tmp_path / "e.jsonl")[0]["record"]["kind"] == "intent"


def test_a_decided_intent_the_spool_cannot_take_is_kept_in_the_error_log(tmp_path):
    w = world(tmp_path)
    H.record_requests(w["ours"])
    err = tmp_path / "errors.jsonl"
    msg = T.delivered(w["send"]())
    status, line = H.handle(msg, w["ours"], str(tmp_path / "nodir" / "r.jsonl"), str(err))
    assert status == 75 and line.startswith("4.3.0")
    kept = lines(err)[0]["record"]
    assert kept["kind"] == "intent" and kept["outcome"] == "allow" and kept["decision"]["decision_id"]
    # the retry is denied as a replay, as the guide says; the kept line is the recovery path
    spool = tmp_path / "r.jsonl"
    assert H.handle(msg, w["ours"], str(spool), str(err))[0] == 0
    assert lines(spool)[0]["reason"] == "message replayed"
    assert _allowed(kept, w["oplane"].node_id) is not None


def test_a_short_write_is_finished_not_reported_as_success(tmp_path, monkeypatch):
    real, calls = os.write, []

    def short_write(fd, data):
        calls.append(len(data))
        return real(fd, bytes(data[:5]))

    monkeypatch.setattr(H.os, "write", short_write)
    H.append_line(str(tmp_path / "r.jsonl"), {"kind": "triage", "subject": "x" * 40})
    monkeypatch.undo()
    assert len(calls) > 1 and lines(tmp_path / "r.jsonl") == [{"kind": "triage", "subject": "x" * 40}]


def test_an_unwritable_outage_journal_defers_instead_of_crashing(tmp_path):
    w = world(tmp_path)
    journal = tmp_path / "out.jsonl"
    journal.write_text("")
    os.chmod(journal, 0o400)
    down = T.PepClient("http://pdp", "t", w["oplane"].node_id,
                       transport=httpx.MockTransport(lambda r: (_ for _ in ()).throw(httpx.ConnectError("down"))),
                       journal=T.OutageJournal(journal))
    adapter = T.EmailAdapter(down, w["oplane"].policy.email, (T.MAILBOX,), clock=lambda: w["clock"]["t"].timestamp())
    status, line = H.handle(T.delivered(w["send"]()), adapter, str(tmp_path / "r.jsonl"))
    assert status == 75 and line.startswith("4.3.0")


def _cfg(tmp_path, **over):
    tok = tmp_path / "pep.token"
    tok.write_text("t\n")
    os.chmod(tok, 0o600)
    cfg = {"url": "https://broker.example.internal:8440", "token_file": str(tok), "node_id": "did:key:z6Mk",
           "policy": "p.yaml", "mailboxes": ["ap@example.org"], "spool": "s.jsonl"}
    cfg.update(over)
    (tmp_path / "h.json").write_text(json.dumps(cfg))
    return str(tmp_path / "h.json")


def test_settings_refuse_plain_http_off_host_and_bad_types(tmp_path):
    H._settings(_cfg(tmp_path))
    H._settings(_cfg(tmp_path, url="http://127.0.0.1:8440"))
    H._settings(_cfg(tmp_path, url="http://[::1]:8440"))
    for bad in ({"url": "http://broker.internal:8440"}, {"spool": 5}, {"mailboxes": [1]}, {"timeout_s": "2"},
                {"timeout_s": True}, {"error_log": ""}):
        try:
            H._settings(_cfg(tmp_path, **bad))
            raise AssertionError(f"accepted {bad}")
        except ValueError:
            pass


def test_main_never_writes_stderr_or_exception_text(tmp_path):
    cfg = _cfg(tmp_path, url="http://broker.internal:8440", error_log=str(tmp_path / "e.jsonl"))
    r = subprocess.run([sys.executable, str(REPO / "examples" / "email-handoff.py"), cfg], input=b"x",
                       capture_output=True, env={})
    assert r.returncode == 75 and r.stdout == b"4.3.5 email adapter settings: ValueError\n" and r.stderr == b"", r
    assert lines(tmp_path / "e.jsonl")[0]["stage"] == "settings"


# ---------- --check-broker and the guide's allowed() ----------

def _whoami(status=200, body=None):
    def respond(request):
        assert request.url.path == "/v1/whoami" and request.headers["authorization"] == "Bearer t"
        return httpx.Response(status, json=body if body is not None else {})
    return httpx.MockTransport(respond)


def test_check_broker_confirms_the_pinned_node_and_the_pep_role(tmp_path, monkeypatch):
    cfg = H._settings(_cfg(tmp_path))
    ok = {"name": "email-adapter", "roles": ["pep"], "node_id": "did:key:z6Mk"}
    monkeypatch.setattr(H, "_transport", lambda c: _whoami(body=ok))
    assert H.check_broker(cfg) == (0, "broker reachable as email-adapter; node id matches")
    monkeypatch.setattr(H, "_transport", lambda c: _whoami(body=dict(ok, node_id="did:key:z6Other")))
    assert H.check_broker(cfg)[1].startswith("4.3.5 the broker's node id")
    monkeypatch.setattr(H, "_transport", lambda c: _whoami(body=dict(ok, roles=["auditor"])))
    assert H.check_broker(cfg)[1].startswith("4.3.5 the token does not have the pep role")
    monkeypatch.setattr(H, "_transport", lambda c: _whoami(status=401))
    assert H.check_broker(cfg) == (75, "4.4.1 broker refused the token (HTTP 401)")
    monkeypatch.setattr(H, "_transport", lambda c: _whoami(status=502))
    assert H.check_broker(cfg) == (75, "4.4.1 broker answered HTTP 502")
    monkeypatch.setattr(H, "_transport", lambda c: _whoami(body=["not", "an", "object"]))
    assert H.check_broker(cfg) == (75, "4.4.1 the broker's answer is not the expected JSON object")


def test_check_broker_reports_local_problems_as_settings_like_a_delivery(tmp_path):
    cfg = H._settings(_cfg(tmp_path, ca_file=str(tmp_path / "missing-ca.pem")))
    assert H.check_broker(cfg) == (75, "4.3.5 email adapter settings: FileNotFoundError")


def _allowed(line, node_id):
    """The guide's allowed(), as printed in docs/EMAIL-ADAPTER.md."""
    import base64
    from datetime import datetime, timedelta
    from aab.canonical import digest
    from aab.models import DecideRequest, request_digest_body
    from aab.peers import PortableDecisionError, verify_portable_decision
    if line.get("kind") != "intent" or line.get("outcome") != "allow":
        return None
    try:
        later = datetime.fromisoformat(line["decision"]["issued_at"]) + timedelta(minutes=5)
        d = verify_portable_decision(line["decision"], {}, later, self_node=node_id, max_age_s=3600)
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


def test_every_param_is_checked_against_the_signature(tmp_path):
    import copy
    w = world(tmp_path)
    H.record_requests(w["ours"])
    spool = tmp_path / "r.jsonl"
    assert H.handle(T.delivered(w["send"]()), w["ours"], str(spool))[0] == 0
    line = lines(spool)[0]
    node = w["oplane"].node_id
    d, intent = _allowed(line, node)
    assert intent["params"] == line["params"] and d["resource"]["id"] == "invoice/INV-7"
    edited = copy.deepcopy(line)
    edited["request"]["context"]["amount"] = "999999.00"
    assert _allowed(edited, node) is None
    forged = copy.deepcopy(line)
    claims_seg = forged["request"]["principal"]["identity"]["proof"].split(".")
    claims_seg[1] = claims_seg[1][:-4] + "AAAA"
    forged["request"]["principal"]["identity"]["proof"] = ".".join(claims_seg)
    assert _allowed(forged, node) is None
    assert _allowed(dict(line, request=None), node) is None


def test_ca_file_is_the_only_trust_for_the_broker_connection(tmp_path, monkeypatch):
    seen, real = {}, ssl.create_default_context

    def fake_context(cafile=None):
        seen["cafile"] = cafile
        return real()

    monkeypatch.setattr(H.ssl, "create_default_context", fake_context)
    H._transport({"ca_file": "/etc/aab-email/broker-ca.pem"})
    assert seen == {"cafile": "/etc/aab-email/broker-ca.pem"}
