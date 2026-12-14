"""Step-up for a person's destructive changes, and the API token lifecycle (expiry, revoke, reload).

Step-up contract (shared with AgentXDR): a destructive POST carries
``"step_up": {"token": "<the caller's own token, re-entered>", "reason": "<typed reason>"}``.
Missing: 403 "step-up required…"; another token or a bad reason: 403 "step-up refused…".
"""

from __future__ import annotations

import argparse
import hashlib
import json
from datetime import datetime, timedelta, timezone

import pytest
import yaml
from fastapi.testclient import TestClient

from aab import cli
from aab.auth import AuthConfigError, TokenEntry, TokenStore, mint_token, token_fingerprint
from aab.server import STEP_UP_REFUSED, STEP_UP_REQUIRED, WRITES_DISABLED, create_app
from helpers import PEP, Agent, base_policy, make_plane

TOKENS = {
    "op": ("oncall", ["operator"]),
    "op2": ("deputy", ["operator"]),
    "aud": ("auditor", ["auditor"]),
    "appr": ("alice", ["approver"]),
    "resp": ("agentxdr-contain", ["responder"]),
    "pep": ("gateway", ["pep"]),
}
CLS = {"agent_class": "research-agent"}
REASON = "confirmed with the owner"


def H(tok):
    return {"Authorization": f"Bearer {tok}"}


def SU(tok, reason=REASON):
    return {"step_up": {"token": tok, "reason": reason}}


def _write_tokens(path, tokens=TOKENS, extra=()):
    doc = {"tokens": [{"name": n, "sha256": hashlib.sha256(t.encode()).hexdigest(), "roles": r} for t, (n, r) in tokens.items()]}
    doc["tokens"] += list(extra)
    path.write_text(yaml.safe_dump(doc, sort_keys=False))


def _app(tmp_path, agent, **kw):
    """A node on ``tmp_path``; calling it again on the same directory is a restart."""
    plane = make_plane(tmp_path, base_policy(agent))
    tf = tmp_path / "tokens.yaml"
    if not tf.exists():
        _write_tokens(tf)
    client = TestClient(create_app(plane, TokenStore.load(tf), tokens_path=tf, **kw), raise_server_exceptions=False)
    return client, plane


@pytest.fixture
def agent():
    return Agent("research-agent")


@pytest.fixture
def env(tmp_path, agent):
    return _app(tmp_path, agent)


def _control(plane, cap):
    return [r for r in plane.ledger.iter_kind("control") if (r.get("action") or {}).get("capability") == cap]


# --- step-up -----------------------------------------------------------------------


def test_operator_unfreeze_needs_step_up(env, agent):
    c, plane = env
    c.post("/v1/freeze", json=CLS, headers=H("op"))
    r = c.post("/v1/unfreeze", json=CLS, headers=H("op"))
    assert r.status_code == 403 and r.json()["detail"].startswith(STEP_UP_REQUIRED)
    assert plane.decide(agent.request(), PEP)["reason"] == "frozen"
    r = c.post("/v1/unfreeze", json={**CLS, **SU("op")}, headers=H("op"))
    assert r.status_code == 200, r.text
    rec = r.json()
    assert rec["reason"] == REASON and rec["step_up"] is True and rec["human_actor"] == "oncall"
    assert plane.decide(agent.request(), PEP)["decision"] == "allow"


def test_another_valid_tokens_value_is_refused_as_step_up(env):
    c, plane = env
    c.post("/v1/freeze", json=CLS, headers=H("op"))
    for other in ("op2", "aud", "resp", "nope", ""):
        r = c.post("/v1/unfreeze", json={**CLS, **SU(other)}, headers=H("op"))
        assert r.status_code == 403 and r.json()["detail"].startswith(STEP_UP_REFUSED), other
    assert _control(plane, "aab.unfreeze") == []


@pytest.mark.parametrize("reason", ["", "short", "     seven     ", "x" * 501])
def test_step_up_reason_is_8_to_500_characters(env, reason):
    c, _ = env
    c.post("/v1/freeze", json=CLS, headers=H("op"))
    r = c.post("/v1/unfreeze", json={**CLS, **SU("op", reason)}, headers=H("op"))
    assert r.status_code == 403 and r.json()["detail"].startswith(STEP_UP_REFUSED)


def test_step_up_reason_is_stripped_and_may_be_repeated_but_not_contradicted(env):
    c, _ = env
    c.post("/v1/freeze", json=CLS, headers=H("op"))
    r = c.post("/v1/unfreeze", json={**CLS, "reason": "something else", **SU("op")}, headers=H("op"))
    assert r.status_code == 422
    r = c.post("/v1/unfreeze", json={**CLS, "reason": REASON, **SU("op", "  " + REASON + "  ")}, headers=H("op"))
    assert r.status_code == 200 and r.json()["reason"] == REASON


def test_the_reentered_token_is_never_stored_or_logged(env, caplog):
    c, plane = env
    c.post("/v1/freeze", json=CLS, headers=H("op"))
    c.post("/v1/unfreeze", json={**CLS, **SU("op2")}, headers=H("op"))  # refused, logged as refused
    c.post("/v1/unfreeze", json={**CLS, **SU("op")}, headers=H("op"))
    ledger = "\n".join(json.dumps(r) for r in plane.ledger.iter_all())
    for secret in ('"op"', '"op2"', hashlib.sha256(b"op").hexdigest(), hashlib.sha256(b"op2").hexdigest()):
        assert secret not in ledger
    assert "step-up refused for oncall" in caplog.text
    assert hashlib.sha256(b"op2").hexdigest() not in caplog.text and "'op2'" not in caplog.text


def test_responder_freeze_and_unfreeze_need_no_step_up(env, agent):
    """The 0.4.0 machine contract AgentXDR relies on is unchanged."""
    c, plane = env
    r = c.post("/v1/freeze", json={**CLS, "reason": "exfiltration"}, headers=H("resp"))
    assert r.status_code == 200 and r.json()["role"] == "responder" and "step_up" not in r.json()
    r = c.post("/v1/unfreeze", json=CLS, headers=H("resp"))
    assert r.status_code == 200 and "step_up" not in r.json()
    assert plane.decide(agent.request(), PEP)["decision"] == "allow"
    # A responder that does send a step-up has it checked like anyone else's.
    c.post("/v1/freeze", json=CLS, headers=H("resp"))
    assert c.post("/v1/unfreeze", json={**CLS, **SU("op")}, headers=H("resp")).status_code == 403


def test_operator_freeze_needs_no_step_up(env):
    c, _ = env
    assert c.post("/v1/freeze", json=CLS, headers=H("op")).status_code == 200


def test_instance_release_needs_step_up(env):
    c, plane = env
    r = c.post("/v1/instances/release", json={"agent_instance": "nhi-1", "reason": REASON}, headers=H("op"))
    assert r.status_code == 403 and r.json()["detail"].startswith(STEP_UP_REQUIRED)
    r = c.post("/v1/instances/release", json={"agent_instance": "nhi-1", **SU("op2")}, headers=H("op"))
    assert r.status_code == 403 and r.json()["detail"].startswith(STEP_UP_REFUSED)
    r = c.post("/v1/instances/release", json={"agent_instance": "nhi-1", **SU("op")}, headers=H("op"))
    assert r.status_code == 200 and r.json()["reason"] == REASON and r.json()["step_up"] is True
    assert len(_control(plane, "aab.instance.release")) == 1


def test_policy_apply_needs_step_up_and_records_the_reason(tmp_path):
    w = Agent("writer", "writer-1")
    plane = make_plane(tmp_path, base_policy(w, mode="observe", grant={"capabilities": {"docs.write": ["update"]}, "ceiling": "internal", "reach": ["internal"]}))
    tf = tmp_path / "tokens.yaml"
    _write_tokens(tf)
    c = TestClient(create_app(plane, TokenStore.load(tf), admin_writes=True), raise_server_exceptions=False)
    plane.decide(w.request(capability="docs.read", verb="get"), PEP)
    digest = c.get("/v1/policy/propose", params={"agent_class": "writer"}, headers=H("op")).json()["proposal_digest"]
    body = {"agent_class": "writer", "proposal_digest": digest}
    r = c.post("/v1/policy/propose/apply", json=body, headers=H("op"))
    assert r.status_code == 403 and r.json()["detail"].startswith(STEP_UP_REQUIRED)
    assert c.post("/v1/policy/propose/apply", json={**body, **SU("op2")}, headers=H("op")).status_code == 403
    assert plane.policy.agents["writer"].mode == "observe"
    r = c.post("/v1/policy/propose/apply", json={**body, **SU("op")}, headers=H("op"))
    assert r.status_code == 200, r.text
    act = _control(plane, "aab.policy.activate")[-1]
    assert act["reason"] == REASON and act["step_up"] is True and act["human_actor"] == "oncall"


def test_apply_without_admin_writes_says_so_before_asking_for_step_up(env):
    c, _ = env
    r = c.post("/v1/policy/propose/apply", json={"agent_class": "research-agent", "proposal_digest": "sha256:" + "0" * 64}, headers=H("op"))
    assert r.status_code == 403 and r.json()["detail"] == WRITES_DISABLED


# --- expiry --------------------------------------------------------------------------


def test_expired_token_is_refused_with_401(tmp_path, agent):
    now = datetime.now(timezone.utc)
    _write_tokens(
        tmp_path / "tokens.yaml",
        extra=[
            {"name": "old", "sha256": hashlib.sha256(b"old").hexdigest(), "roles": ["auditor"], "expires_at": (now - timedelta(minutes=1)).strftime("%Y-%m-%dT%H:%M:%SZ")},
            {"name": "new", "sha256": hashlib.sha256(b"new").hexdigest(), "roles": ["auditor"], "expires_at": (now + timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")},
        ],
    )
    c, _ = _app(tmp_path, agent)
    r = c.get("/v1/whoami", headers=H("old"))
    assert r.status_code == 401 and r.json()["detail"].startswith("token expired at ")
    assert c.get("/v1/whoami", headers=H("new")).status_code == 200
    rows = {t["name"]: t for t in c.get("/v1/tokens", headers=H("aud")).json()["tokens"]}
    assert rows["old"]["expired"] is True and rows["old"]["last_used_at"] is None
    assert rows["new"]["expired"] is False and rows["new"]["expires_at"].endswith("Z")


@pytest.mark.parametrize("value", ["2027-01-01", "2027-01-01T00:00:00", "2027-01-01T00:00:00+02:00", "tomorrow", 5])
def test_expires_at_must_be_rfc3339_utc(tmp_path, value):
    f = tmp_path / "t.yaml"
    f.write_text(yaml.safe_dump({"tokens": [{"name": "x", "sha256": "a" * 64, "roles": ["auditor"], "expires_at": value}]}))
    with pytest.raises(AuthConfigError):
        TokenStore.load(f)


def test_expires_at_accepts_quoted_and_yaml_timestamps(tmp_path):
    f = tmp_path / "t.yaml"
    f.write_text('tokens:\n- {name: a, sha256: "' + "a" * 64 + '", roles: [auditor], expires_at: "2027-01-01T00:00:00Z"}\n'
                 '- {name: b, sha256: "' + "b" * 64 + '", roles: [auditor], expires_at: 2027-01-01T00:00:00Z}\n')
    a, b = TokenStore.load(f).entries
    assert a.expires_at == b.expires_at == datetime(2027, 1, 1, tzinfo=timezone.utc)


def test_cli_token_create_with_expiry(tmp_path):
    f = tmp_path / "tokens.yaml"
    cli.cmd_token_create(argparse.Namespace(name="temp", roles="auditor", tokens_file=str(f), expires="30d"))
    cli.cmd_token_create(argparse.Namespace(name="fixed", roles="operator", tokens_file=str(f), expires="2099-01-01T00:00:00Z"))
    cli.cmd_token_create(argparse.Namespace(name="forever", roles="approver", tokens_file=str(f), expires=None))
    rows = {e.name: e for e in TokenStore.load(f).entries}
    assert timedelta(days=29) < rows["temp"].expires_at - datetime.now(timezone.utc) <= timedelta(days=30)
    assert rows["fixed"].expires_at == datetime(2099, 1, 1, tzinfo=timezone.utc)
    assert rows["forever"].expires_at is None
    for bad in ("2020-01-01T00:00:00Z", "0d", "soon", "2099-01-01T00:00:00+01:00"):
        with pytest.raises(SystemExit):
            cli.cmd_token_create(argparse.Namespace(name="x" + bad[:2], roles="auditor", tokens_file=str(f), expires=bad))


# --- revoke ---------------------------------------------------------------------------


def test_revoke_needs_operator_and_step_up(env):
    c, plane = env
    for tok in ("aud", "appr", "resp", "pep"):
        assert c.post("/v1/tokens/deputy/revoke", json=SU(tok), headers=H(tok)).status_code == 403
    r = c.post("/v1/tokens/deputy/revoke", headers=H("op"))
    assert r.status_code == 403 and r.json()["detail"].startswith(STEP_UP_REQUIRED)
    r = c.post("/v1/tokens/deputy/revoke", json=SU("op2"), headers=H("op"))
    assert r.status_code == 403 and r.json()["detail"].startswith(STEP_UP_REFUSED)
    assert c.post("/v1/tokens/nobody/revoke", json=SU("op"), headers=H("op")).status_code == 404
    assert _control(plane, "aab.token.revoke") == []


def test_revoke_takes_effect_now_and_is_recorded(env):
    c, plane = env
    assert c.get("/v1/whoami", headers=H("op2")).status_code == 200
    r = c.post("/v1/tokens/deputy/revoke", json=SU("op", "laptop stolen at the airport"), headers=H("op"))
    assert r.status_code == 200 and r.json()["revoked"] == "deputy" and r.json()["own_token"] is False
    r = c.get("/v1/whoami", headers=H("op2"))
    assert r.status_code == 401 and r.json()["detail"].startswith("token revoked")
    rec = _control(plane, "aab.token.revoke")[0]
    assert rec["human_actor"] == "oncall" and rec["reason"] == "laptop stolen at the airport" and rec["step_up"] is True
    assert rec["target"] == {"token": "deputy", "fingerprint": token_fingerprint(hashlib.sha256(b"op2").digest()), "roles": ["operator"]}
    assert hashlib.sha256(b"op2").hexdigest() not in json.dumps(rec)
    assert c.post("/v1/tokens/deputy/revoke", json=SU("op"), headers=H("op")).status_code == 409
    rows = {t["name"]: t for t in c.get("/v1/tokens", headers=H("aud")).json()["tokens"]}
    assert rows["deputy"]["revoked"] is True and rows["deputy"]["revoked_by"] == "oncall"
    assert plane.ledger.verify()["ok"] is True


def test_revoke_works_without_admin_writes_and_the_file_is_untouched(env, tmp_path):
    c, _ = env
    before = (tmp_path / "tokens.yaml").read_bytes()
    assert c.post("/v1/tokens/agentxdr-contain/revoke", json=SU("op"), headers=H("op")).status_code == 200
    assert (tmp_path / "tokens.yaml").read_bytes() == before
    assert c.post("/v1/freeze", json=CLS, headers=H("resp")).status_code == 401


def test_a_token_may_revoke_itself(env):
    c, _ = env
    r = c.post("/v1/tokens/oncall/revoke", json=SU("op", "my token leaked, kill it"), headers=H("op"))
    assert r.status_code == 200 and r.json()["own_token"] is True
    assert c.get("/v1/whoami", headers=H("op")).status_code == 401


def test_revocation_survives_restart_and_a_reminted_token_works(tmp_path, agent):
    c, _ = _app(tmp_path, agent)
    assert c.post("/v1/tokens/deputy/revoke", json=SU("op"), headers=H("op")).status_code == 200
    c2, plane2 = _app(tmp_path, agent)  # a new create_app on the same data dir
    assert c2.get("/v1/whoami", headers=H("op2")).status_code == 401
    # The host mints a new token under the same name: a new hash, so not revoked.
    tokens = dict(TOKENS)
    del tokens["op2"]
    tokens["op2-new"] = ("deputy", ["operator"])
    _write_tokens(tmp_path / "tokens.yaml", tokens)
    c3, plane3 = _app(tmp_path, agent)
    assert c3.get("/v1/whoami", headers=H("op2-new")).json()["name"] == "deputy"
    assert c3.get("/v1/whoami", headers=H("op2")).status_code == 401
    assert plane3.ledger.verify()["ok"] is True


# --- reload ---------------------------------------------------------------------------


def test_reload_is_guarded_by_admin_writes(env):
    c, _ = env
    r = c.post("/v1/tokens/reload", headers=H("op"))
    assert r.status_code == 403 and r.json()["detail"] == WRITES_DISABLED
    assert c.post("/v1/tokens/reload", headers=H("aud")).json()["detail"] == "token lacks the required role"


def test_reload_picks_up_new_and_removed_tokens(tmp_path, agent):
    c, plane = _app(tmp_path, agent, admin_writes=True)
    assert c.get("/v1/whoami", headers=H("fresh")).status_code == 401
    tokens = dict(TOKENS)
    del tokens["appr"]
    tokens["fresh"] = ("bob", ["approver"])
    tokens["op2"] = ("deputy", ["operator", "auditor"])
    _write_tokens(tmp_path / "tokens.yaml", tokens)
    r = c.post("/v1/tokens/reload", json={"reason": "bob joined"}, headers=H("op"))
    assert r.status_code == 200, r.text
    assert r.json()["added"] == ["bob"] and r.json()["removed"] == ["alice"] and r.json()["changed"] == ["deputy"]
    assert c.get("/v1/whoami", headers=H("fresh")).json()["name"] == "bob"
    assert c.get("/v1/whoami", headers=H("appr")).status_code == 401
    rec = _control(plane, "aab.tokens.reload")[0]
    assert rec["human_actor"] == "oncall" and rec["reason"] == "bob joined" and rec["detail"]["count"] == 6
    assert not any(hashlib.sha256(t.encode()).hexdigest() in json.dumps(rec) for t in tokens)


@pytest.mark.parametrize(
    "text",
    [
        "tokens: [",  # not YAML
        "tokens:\n- {name: x, sha256: nothex, roles: [operator]}\n",
        "tokens:\n- {name: x, sha256: '" + "a" * 64 + "', roles: [operator], expires_at: '2027-01-01'}\n",
        "tokens: []\n",
    ],
)
def test_reload_refuses_a_bad_file_and_keeps_the_old_set(tmp_path, agent, text):
    c, plane = _app(tmp_path, agent, admin_writes=True)
    (tmp_path / "tokens.yaml").write_text(text)
    r = c.post("/v1/tokens/reload", headers=H("op"))
    assert r.status_code == 422 and "previous tokens still active" in r.json()["detail"]
    assert c.get("/v1/whoami", headers=H("op2")).status_code == 200
    assert _control(plane, "aab.tokens.reload") == []


def test_reload_keeps_revocations(tmp_path, agent):
    c, _ = _app(tmp_path, agent, admin_writes=True)
    c.post("/v1/tokens/deputy/revoke", json=SU("op"), headers=H("op"))
    assert c.post("/v1/tokens/reload", headers=H("op")).status_code == 200
    assert c.get("/v1/whoami", headers=H("op2")).status_code == 401


def test_reload_without_a_tokens_file(env, tmp_path, agent):
    plane = env[1]
    c = TestClient(create_app(plane, TokenStore.load(tmp_path / "tokens.yaml"), admin_writes=True), raise_server_exceptions=False)
    assert c.post("/v1/tokens/reload", headers=H("op")).status_code == 409
    assert c.get("/v1/tokens", headers=H("op")).json()["reloadable"] is False


# --- the tokens view and machine roles -----------------------------------------------------


def test_tokens_view_lists_responder_freezes(env):
    c, _ = env
    c.post("/v1/freeze", json={**CLS, "reason": "exfiltration"}, headers=H("resp"))
    c.post("/v1/freeze", json={"agent_instance": "nhi-9", "reason": "operator call"}, headers=H("op"))
    body = c.get("/v1/tokens", headers=H("aud")).json()
    assert body["admin_writes"] is False and body["reloadable"] is True
    rows = {t["name"]: t for t in body["tokens"]}
    assert [(f["agent_class"], f["reason"]) for f in rows["agentxdr-contain"]["freezes"]] == [("research-agent", "exfiltration")]
    assert rows["agentxdr-contain"]["machine"] is True
    assert "freezes" not in rows["oncall"]
    for t in body["tokens"]:
        assert "sha256" not in t and not any(hashlib.sha256(k.encode()).hexdigest()[:8] in json.dumps(t) for k in TOKENS)


@pytest.mark.parametrize("tok,role", [("resp", "responder"), ("pep", "pep")])
def test_console_signin_refuses_machine_roles_by_name(env, tok, role):
    c, plane = env
    r = c.post("/v1/console/signin", headers=H(tok))
    assert r.status_code == 403
    d = r.json()["detail"]
    assert d.startswith("console sign-in refused") and f"{role} is a machine role" in d
    assert _control(plane, "aab.console.signin") == []


# --- the CLI sends a step-up ------------------------------------------------------------


class _Resp:
    def __init__(self, status, data):
        self.status_code, self._data, self.text = status, data, json.dumps(data)

    def json(self):
        return self._data


def test_cli_unfreeze_prompts_for_token_and_reason(env, monkeypatch, capsys):
    c, plane = env
    c.post("/v1/freeze", json=CLS, headers=H("op"))
    monkeypatch.setattr(cli, "_call", lambda method, path, **kw: c.request(method, path, headers=H("op"), **kw).json())
    monkeypatch.setattr(cli, "_interactive", lambda: True)
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt="": "op")
    cli.cmd_unfreeze(argparse.Namespace(instance=None, agent_class="research-agent", reason="incident closed out"))
    rec = _control(plane, "aab.unfreeze")[-1]
    assert rec["reason"] == "incident closed out" and rec["step_up"] is True


def test_cli_step_up_refuses_without_a_terminal(monkeypatch):
    monkeypatch.setattr(cli, "_interactive", lambda: False)
    with pytest.raises(SystemExit):
        cli.step_up_body("incident closed out")


def test_cli_step_up_asks_for_a_reason_when_none_given(monkeypatch):
    monkeypatch.setattr(cli, "_interactive", lambda: True)
    monkeypatch.setattr("builtins.input", lambda prompt="": "  the reason typed here ")
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt="": "tok")
    assert cli.step_up_body("") == {"step_up": {"token": "tok", "reason": "the reason typed here"}}
    with pytest.raises(SystemExit):
        cli.step_up_body("short")


def test_mint_token_unchanged():
    token, h = mint_token()
    assert token.startswith("aab_") and hashlib.sha256(token.encode()).hexdigest() == h
    assert TokenEntry("x", bytes.fromhex(h), frozenset({"pep"})).expires_at is None


# --- independent-review fixes -----------------------------------------------------------------

import dataclasses
import threading

from aab import server
from aab.server import UNFREEZE_STEP_UP_REQUIRED

OPRESP = {"name": "agentxdr-legacy", "sha256": hashlib.sha256(b"opresp").hexdigest(), "roles": ["operator", "responder"]}


def test_operator_responder_token_must_step_up_to_unfreeze(tmp_path, agent):
    """A 0.3.1-era AgentXDR contain token (operator+responder) is refused without a step-up, by name."""
    _write_tokens(tmp_path / "tokens.yaml", extra=[OPRESP])
    c, plane = _app(tmp_path, agent)
    assert c.post("/v1/freeze", json=CLS, headers=H("opresp")).status_code == 200
    r = c.post("/v1/unfreeze", json=CLS, headers=H("opresp"))
    assert r.status_code == 403
    d = r.json()["detail"]
    assert d == UNFREEZE_STEP_UP_REQUIRED and d.startswith(STEP_UP_REQUIRED)
    assert "AgentXDR" in d and "responder-only token" in d
    assert plane.decide(agent.request(), PEP)["reason"] == "frozen"
    r = c.post("/v1/unfreeze", json={**CLS, **SU("opresp")}, headers=H("opresp"))
    assert r.status_code == 200 and r.json()["step_up"] is True
    assert plane.decide(agent.request(), PEP)["decision"] == "allow"
    # Not exempt for a responder's own freeze either: holding operator means stepping up.
    c.post("/v1/freeze", json=CLS, headers=H("resp"))
    assert c.post("/v1/unfreeze", json=CLS, headers=H("opresp")).json()["detail"] == UNFREEZE_STEP_UP_REQUIRED


def _stream(c, monkeypatch, path, method_name, effects):
    """GET ``path`` as the auditor while ``effects[i]`` runs after the i-th ledger read; must end."""
    plane = c.app.state.plane
    orig = getattr(plane.ledger, method_name)
    calls = []

    if method_name == "tail":
        def wrapped(*a, **kw):
            out = orig(*a, **kw)
            calls.append(1)
            if len(calls) <= len(effects):
                effects[len(calls) - 1]()
            return out
    else:  # iter_all: the i-th effect runs once the i-th record has gone out
        def wrapped(*a, **kw):
            for i, rec in enumerate(orig(*a, **kw)):
                yield rec
                if i < len(effects):
                    effects[i]()

    monkeypatch.setattr(plane.ledger, method_name, wrapped)
    out = {}
    t = threading.Thread(target=lambda: out.setdefault("r", c.get(path, headers=H("aud"))), daemon=True)
    t.start()
    t.join(20)
    assert not t.is_alive(), f"{path} did not end"
    return out["r"]


def _revoke(c, name):
    e = c.app.state.tokens.get(name)
    return lambda: c.app.state.plane.revoke_token(actor="oncall", name=name, fingerprint=e.fingerprint, roles=e.roles, reason=REASON, step_up=True)


def _swap(c, fn):
    def go():
        c.app.state.tokens = TokenStore([e2 for e2 in (fn(e) for e in c.app.state.tokens.entries) if e2 is not None])
    return go


def _events(body):
    return [json.loads(line[6:]) for line in body.splitlines() if line.startswith("data: ")]


def test_feed_stream_ends_when_its_token_is_revoked(env, monkeypatch):
    c, _ = env
    c.post("/v1/freeze", json=CLS, headers=H("op"))
    # Another token's revocation does not end it; its own does, before the next batch.
    r = _stream(c, monkeypatch, "/v1/feed/stream", "tail", [_revoke(c, "deputy"), lambda: None, _revoke(c, "auditor")])
    assert r.status_code == 200
    assert "event: end" in r.text and _events(r.text)[-1] == {"reason": "token revoked"}
    revokes = [e for e in _events(r.text) if (e.get("action") or {}).get("capability") == "aab.token.revoke"]
    # Deputy's revocation was delivered; the stream stopped before the auditor's own.
    assert [e["target"]["token"] for e in revokes] == ["deputy"]


@pytest.mark.parametrize(
    "change,reason",
    [
        (lambda e: None if e.name == "auditor" else e, "token no longer in the tokens file"),
        (lambda e: dataclasses.replace(e, sha256=hashlib.sha256(b"other").digest()) if e.name == "auditor" else e, "token no longer in the tokens file"),
        (lambda e: dataclasses.replace(e, expires_at=datetime.now(timezone.utc) - timedelta(seconds=1)) if e.name == "auditor" else e, "token expired"),
        (lambda e: dataclasses.replace(e, roles=frozenset({"approver"})) if e.name == "auditor" else e, "token lacks the required role"),
    ],
)
def test_feed_stream_ends_when_its_token_is_reloaded_away_or_expires(env, monkeypatch, change, reason):
    c, _ = env
    r = _stream(c, monkeypatch, "/v1/feed/stream", "tail", [_swap(c, change)])
    assert _events(r.text)[-1] == {"reason": reason}


def test_ledger_export_stops_when_its_token_is_revoked(env, monkeypatch):
    c, plane = env
    for _ in range(3):
        c.post("/v1/freeze", json=CLS, headers=H("op"))
    monkeypatch.setattr(server, "EXPORT_CHECK_EVERY", 1)
    total = sum(1 for _ in plane.ledger.iter_all()) + 1  # + the export's own record
    r = _stream(c, monkeypatch, "/v1/ledger/export", "iter_all", [_revoke(c, "auditor")])
    lines = [json.loads(x) for x in r.text.splitlines()]
    assert lines[-1] == {"export_aborted": "token revoked"}
    assert 1 <= len(lines) - 1 < total


@pytest.mark.parametrize("name", ["team/alice", " alice", "alice ", "al\tice", "al\nice", "al\x7fice", "al\x00ice"])
def test_token_names_that_cannot_be_revoked_or_recorded_are_refused(tmp_path, name):
    f = tmp_path / "t.yaml"
    f.write_text(yaml.safe_dump({"tokens": [{"name": name, "sha256": "a" * 64, "roles": ["auditor"]}]}))
    with pytest.raises(AuthConfigError) as exc:
        TokenStore.load(f)
    assert str(exc.value).startswith("token 1: name must not") and name not in str(exc.value)
    g = tmp_path / "tokens.yaml"
    with pytest.raises(SystemExit):
        cli.cmd_token_create(argparse.Namespace(name=name, roles="auditor", tokens_file=str(g), expires=None))
    assert not g.exists()


BAD_SHAPES = [
    "tokens:\n- {name: x, sha256: '" + "a" * 64 + "', roles: [[operator]]}\n",
    "tokens:\n- {name: x, sha256: '" + "a" * 64 + "', roles: [{operator: 1}]}\n",
    "tokens:\n- {name: x, sha256: '" + "a" * 64 + "', roles: [operator], expires_at: 2027-13-45T00:00:00Z}\n",
]


@pytest.mark.parametrize("text", BAD_SHAPES)
def test_structurally_bad_tokens_file_is_a_config_error(tmp_path, text):
    f = tmp_path / "t.yaml"
    f.write_text(text)
    with pytest.raises(AuthConfigError) as exc:
        TokenStore.load(f)
    assert "a" * 64 not in str(exc.value) and "2027-13-45" not in str(exc.value)


@pytest.mark.parametrize("text", BAD_SHAPES)
def test_reload_refuses_a_structurally_bad_file_with_422(tmp_path, agent, text):
    c, plane = _app(tmp_path, agent, admin_writes=True)
    (tmp_path / "tokens.yaml").write_text(text)
    r = c.post("/v1/tokens/reload", headers=H("op"))
    assert r.status_code == 422 and "previous tokens still active" in r.json()["detail"], r.text
    assert "a" * 64 not in r.text
    assert c.get("/v1/whoami", headers=H("op2")).status_code == 200
    assert _control(plane, "aab.tokens.reload") == []


@pytest.mark.parametrize("text", BAD_SHAPES + ["tokens: [", "tokens:\n- {name: a/b, sha256: '" + "a" * 64 + "', roles: [pep]}\n"])
def test_serve_refuses_a_bad_tokens_file_with_one_line(tmp_path, monkeypatch, capsys, text):
    import uvicorn

    f = tmp_path / "tokens.yaml"
    f.write_text(text)
    for var, val in (("AAB_SIGNING_KEY", "k.pem"), ("AAB_POLICY", "p.yaml"), ("AAB_TOKENS_FILE", str(f))):
        monkeypatch.setenv(var, val)
    monkeypatch.setattr(uvicorn, "run", lambda *a, **kw: pytest.fail("started with a bad tokens file"))
    with pytest.raises(SystemExit) as exc:
        cli.cmd_serve(argparse.Namespace(host="127.0.0.1", port=0))
    assert exc.value.code == 2
    err = capsys.readouterr().err
    assert err.startswith("aab: AAB_TOKENS_FILE rejected: ") and err.count("\n") == 1
    assert "Traceback" not in err and "a" * 64 not in err


def test_cli_unfreeze_no_step_up_for_a_responder_token(env, monkeypatch, capsys):
    c, plane = env

    def call_as(tok):
        def _call(method, path, **kw):
            r = c.request(method, path, headers=H(tok), **kw)
            if r.status_code >= 400:
                cli._die(f"{method} {path}: HTTP {r.status_code}: {r.text[:500]}", 1)
            return r.json()
        return _call

    monkeypatch.setattr(cli, "_interactive", lambda: False)  # no terminal: a script
    args = cli.build_parser().parse_args(["unfreeze", "--class", "research-agent", "--no-step-up", "--reason", "contained"])
    c.post("/v1/freeze", json=CLS, headers=H("resp"))
    monkeypatch.setattr(cli, "_call", call_as("resp"))
    args.fn(args)
    rec = _control(plane, "aab.unfreeze")[-1]
    assert rec["role"] == "responder" and "step_up" not in rec and rec["reason"] == "contained"
    # The node still refuses an operator token without a step-up.
    c.post("/v1/freeze", json=CLS, headers=H("op"))
    monkeypatch.setattr(cli, "_call", call_as("op"))
    with pytest.raises(SystemExit):
        args.fn(args)
    assert "step-up required" in capsys.readouterr().err
    # Without --no-step-up and without a terminal the CLI refuses before sending anything.
    plain = cli.build_parser().parse_args(["unfreeze", "--class", "research-agent"])
    with pytest.raises(SystemExit):
        plain.fn(plain)
    assert "needs a step-up" in capsys.readouterr().err


def test_reload_with_nothing_changed_records_nothing(tmp_path, agent):
    c, plane = _app(tmp_path, agent, admin_writes=True)
    r = c.post("/v1/tokens/reload", json={"reason": "just checking"}, headers=H("op"))
    assert r.status_code == 200
    body = r.json()
    assert body["unchanged"] is True and body["recorded"] is None and body["count"] == len(TOKENS)
    assert body["added"] == body["removed"] == body["changed"] == []
    assert _control(plane, "aab.tokens.reload") == []
    _write_tokens(tmp_path / "tokens.yaml", extra=[OPRESP])
    r = c.post("/v1/tokens/reload", headers=H("op"))
    assert r.json()["unchanged"] is False and r.json()["added"] == ["agentxdr-legacy"]
    assert len(_control(plane, "aab.tokens.reload")) == 1
