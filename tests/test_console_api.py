"""The console's API: read models, admin writes behind AAB_ADMIN_WRITES, and the /console route."""

import hashlib
import json
import os
from datetime import datetime, timezone

import pytest
import yaml
from fastapi.testclient import TestClient

from aab.auth import TokenEntry, TokenStore
from aab.server import CONSOLE_HEADERS, WRITES_DISABLED, create_app
from helpers import Agent, make_plane

TOKENS = {
    "pep": ("gateway", ["pep"]),
    "op": ("oncall", ["operator"]),
    "appr": ("alice", ["approver"]),
    "aud": ("auditor", ["auditor"]),
}


def _store():
    return TokenStore([TokenEntry(name, hashlib.sha256(tok.encode()).digest(), frozenset(roles)) for tok, (name, roles) in TOKENS.items()])


def H(tok):
    return {"Authorization": f"Bearer {tok}"}


def SU(tok="op", reason="reviewed with the team"):
    """A step-up: the caller's own token re-entered, and a typed reason."""
    return {"step_up": {"token": tok, "reason": reason}}


def _doc(research: Agent, writer: Agent) -> dict:
    return {
        "policy_version": "test.1",
        "agents": {
            "research": {
                "mode": "enforce",
                "description": "Research assistant",
                "identities": [research.did],
                "grant": {
                    "capabilities": {"db.read": ["get"]},
                    "ceiling": "internal",
                    "reach": ["internal"],
                    "budget": {"limit": "100", "currency": "USD"},
                },
                "credentials": {"db.read": {"ref": "dev://research-db", "ttl_s": 60}},
            },
            "writer": {
                "mode": "observe",
                "identities": [writer.did],
                "grant": {"capabilities": {"docs.write": ["update"]}, "ceiling": "internal", "reach": ["internal"]},
            },
        },
    }


def _build(tmp_path, agents=None, doc=None):
    r, w, ghost = agents or (Agent("research", "research-1"), Agent("writer", "writer-1"), Agent("ghost"))
    tmp_path.mkdir(parents=True, exist_ok=True)
    plane = make_plane(tmp_path, doc or _doc(r, w))

    def app(**kw):
        return TestClient(create_app(plane, _store(), **kw), raise_server_exceptions=False)

    client = app()

    def decide(agent, **kw):
        body = agent.request(**kw).model_dump(mode="json", exclude_none=True)
        resp = client.post("/v1/decide", json=body, headers=H("pep"))
        assert resp.status_code == 200, resp.text
        return resp.json()

    decide(r)  # allow
    decide(r, amount="10.00", currency="USD")  # allow, spends
    decide(r, capability="db.write", verb="update")  # deny: capability
    decide(ghost)  # hard deny: not enrolled
    decide(w, capability="docs.read", verb="get")  # observe: allowed, would be denied
    return {"client": client, "app": app, "plane": plane, "tmp": tmp_path, "decide": decide, "agents": (r, w, ghost)}


@pytest.fixture
def env(tmp_path):
    return _build(tmp_path)


def _digest(c, cls="writer"):
    return c.get("/v1/policy/propose", params={"agent_class": cls}, headers=H("op")).json()["proposal_digest"]


READS = ["/v1/policy", "/v1/stats", "/v1/spend", "/v1/freezes", "/v1/peps", "/v1/ledger/export"]


@pytest.mark.parametrize("path", READS + ["/v1/tokens", "/v1/whoami"])
def test_every_endpoint_needs_a_token(env, path):
    assert env["client"].get(path).status_code == 401
    assert env["client"].get(path, headers=H("nope")).status_code == 401


@pytest.mark.parametrize("path", READS)
def test_reads_are_operator_or_auditor(env, path):
    c = env["client"]
    assert c.get(path, headers=H("op")).status_code == 200
    assert c.get(path, headers=H("aud")).status_code == 200
    assert c.get(path, headers=H("appr")).status_code == 403
    assert c.get(path, headers=H("pep")).status_code == 403


def test_whoami_any_role(env):
    c, plane = env["client"], env["plane"]
    for tok, (name, roles) in TOKENS.items():
        body = c.get("/v1/whoami", headers=H(tok)).json()
        assert body == {"name": name, "roles": roles, "node_id": plane.node_id, "admin_writes": False, "idle_timeout_s": 900}


def test_policy_view(env):
    body = env["client"].get("/v1/policy", headers=H("aud")).json()
    assert body["policy_version"] == "test.1"
    assert body["classification_levels"] == ["public", "internal", "confidential", "restricted"]
    assert body["decisions"] == {"ttl_s": 60, "approval_ttl_s": 3600}
    research = body["agents"]["research"]
    assert research["mode"] == "enforce" and research["description"] == "Research assistant"
    assert research["grant"]["budget"] == {"limit": "100", "currency": "USD", "period": "day"}
    assert research["grant"]["escalate"] == {"above_amount": None, "capabilities": {}}
    assert research["credentials"] == {"db.read": {"ref": "dev://research-db", "ttl_s": 60, "inject": "authorization_bearer"}}
    assert body["agents"]["writer"]["mode"] == "observe"
    assert body["federation"] == {"peers": {}, "publish": {}, "min_reputation": None}


def test_stats_buckets_and_reasons(env):
    c = env["client"]
    body = c.get("/v1/stats?hours=3", headers=H("op")).json()
    assert body["window_hours"] == 3 and len(body["buckets"]) == 3
    now_hour = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:00:00Z")
    assert body["buckets"][-1]["hour"] == now_hour
    assert body["buckets"][0] == {"hour": body["since"], "allow": 0, "deny": 0, "escalate": 0, "would_deny": 0}
    assert body["totals"] == {"allow": 3, "deny": 2, "escalate": 0, "would_deny": 1}
    assert body["deny_by"] == {"binding": 1, "capability": 1}
    assert body["by_class"]["research"] == {"allow": 2, "deny": 1, "escalate": 0}
    assert body["by_class"]["writer"] == {"allow": 1, "deny": 0, "escalate": 0}
    assert len(c.get("/v1/stats", headers=H("op")).json()["buckets"]) == 24
    assert c.get("/v1/stats?hours=0", headers=H("op")).status_code == 422
    assert c.get("/v1/stats?hours=169", headers=H("op")).status_code == 422


def test_spend(env):
    body = env["client"].get("/v1/spend", headers=H("op")).json()
    assert body["classes"]["research"] == [
        {"currency": "USD", "period": "day", "limit": "100", "spent_day": "10.00", "spent_month": "10.00"}
    ]
    assert "writer" not in body["classes"]


def test_freezes(env):
    c = env["client"]
    assert c.get("/v1/freezes", headers=H("aud")).json() == {"classes": [], "instances": []}
    c.post("/v1/freeze", json={"agent_instance": "research-1", "reason": "odd deletes"}, headers=H("op"))
    c.post("/v1/freeze", json={"agent_class": "writer", "reason": "review"}, headers=H("op"))
    body = c.get("/v1/freezes", headers=H("aud")).json()
    assert [(i["agent_instance"], i["reason"], i["by"]) for i in body["instances"]] == [("research-1", "odd deletes", "oncall")]
    assert body["classes"][0]["agent_class"] == "writer" and body["classes"][0]["at"].endswith("Z")
    assert c.post("/v1/unfreeze", json={"agent_instance": "research-1"}, headers=H("op")).status_code == 403
    assert c.post("/v1/unfreeze", json={"agent_instance": "research-1", **SU()}, headers=H("op")).status_code == 200
    assert c.get("/v1/freezes", headers=H("aud")).json()["instances"] == []


def test_peps(env):
    c = env["client"]
    c.post("/v1/outages", json={"started_at": "2026-12-10T10:00:00Z", "denied_count": 2}, headers=H("pep"))
    body = c.get("/v1/peps", headers=H("op")).json()
    assert len(body["peps"]) == 1
    p = body["peps"][0]
    assert p["name"] == "gateway" and p["decisions_24h"] == 5 and p["outages_24h"] == 1
    assert p["last_decision_at"].endswith("Z")


def test_tokens_operator_or_auditor_and_no_hashes(env):
    c = env["client"]
    assert c.get("/v1/tokens", headers=H("appr")).status_code == 403
    assert c.get("/v1/tokens", headers=H("pep")).status_code == 403
    assert c.get("/v1/tokens", headers=H("aud")).status_code == 200
    r = c.get("/v1/tokens", headers=H("op"))
    rows = {t["name"]: t for t in r.json()["tokens"]}
    assert set(rows) == {"gateway", "oncall", "alice", "auditor"}
    full = hashlib.sha256(b"op").hexdigest()
    assert full[:8] not in r.text and "sha256" not in r.text
    assert rows["oncall"]["expires_at"] is None and rows["oncall"]["revoked"] is False
    assert rows["gateway"]["machine"] is True and rows["oncall"]["machine"] is False
    assert rows["oncall"]["roles"] == ["operator"]
    assert rows["oncall"]["last_used_at"].endswith("Z") and rows["gateway"]["last_used_at"].endswith("Z")
    assert rows["alice"]["last_used_at"].endswith("Z")  # its refused GET above still authenticated


def test_export_is_ndjson_in_seq_order(env):
    r = env["client"].get("/v1/ledger/export", headers=H("aud"))
    assert r.headers["content-type"].startswith("application/x-ndjson")
    assert r.headers["content-disposition"].startswith('attachment; filename="aab-ledger-')
    lines = r.text.splitlines()
    seqs = [json.loads(line)["seq"] for line in lines]
    assert seqs == list(range(1, len(seqs) + 1)) and len(seqs) == env["plane"].ledger.head[0]


# --- admin writes ---------------------------------------------------------------


def test_writes_disabled_by_default(env):
    c = env["client"]
    r = c.post("/v1/agents", json={"agent_class": "triage", "identity": Agent("triage").did}, headers=H("op"))
    assert r.status_code == 403 and r.json() == {"detail": WRITES_DISABLED, "cli": "aab enroll <agent-class> --identity <binding>"}
    r = c.post("/v1/policy/propose/apply", json={"agent_class": "writer"}, headers=H("op"))
    assert r.status_code == 403 and r.json()["cli"] == "aab propose <agent-class> --apply"
    # Role is checked before the switch, so the hint never leaks to the wrong caller.
    assert c.post("/v1/agents", json={"agent_class": "x", "identity": "y"}, headers=H("appr")).json()["detail"] == "token lacks the required role"
    assert c.post("/v1/agents", json={"agent_class": "x", "identity": "y"}).status_code == 401


def test_enroll(env):
    c, plane, pol = env["app"](admin_writes=True), env["plane"], env["tmp"] / "policy.yaml"
    os.chmod(pol, 0o640)
    assert c.get("/v1/whoami", headers=H("op")).json()["admin_writes"] is True
    t = Agent("triage")
    r = c.post("/v1/agents", json={"agent_class": "triage", "identity": t.did, "description": "Sorts tickets"}, headers=H("op"))
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["agent_class"] == "triage" and body["mode"] == "observe" and body["policy_version"] != "test.1"
    view = c.get("/v1/policy", headers=H("op")).json()
    assert view["policy_version"] == body["policy_version"]
    assert view["agents"]["triage"]["identities"] == [t.did] and view["agents"]["triage"]["description"] == "Sorts tickets"
    assert yaml.safe_load(pol.read_text())["agents"]["triage"]["mode"] == "observe"
    assert oct(pol.stat().st_mode & 0o777) == "0o640"
    activation = list(plane.ledger.iter_kind("control"))[-1]
    assert activation["action"]["capability"] == "aab.policy.activate" and activation["human_actor"] == "oncall"
    assert c.post("/v1/agents", json={"agent_class": "triage", "identity": t.did}, headers=H("op")).status_code == 409
    assert c.post("/v1/agents", json={"agent_class": "triage", "identity": t.did}, headers=H("aud")).status_code == 403


def test_enroll_invalid_policy_keeps_the_old_one(env):
    c, plane, pol = env["app"](admin_writes=True), env["plane"], env["tmp"] / "policy.yaml"
    before = pol.read_text()
    r = c.post("/v1/agents", json={"agent_class": "big", "identity": "did:key:" + "z" * 600}, headers=H("op"))
    assert r.status_code == 422 and "previous policy still active" in r.json()["detail"]
    assert pol.read_text() == before and plane.policy.version == "test.1"


def test_failed_activation_restores_the_file(env, monkeypatch):
    c, plane, pol = env["app"](admin_writes=True), env["plane"], env["tmp"] / "policy.yaml"
    before = pol.read_text()

    def boom(_actor, **_kw):
        raise ValueError("dev credentials are disabled")

    monkeypatch.setattr(plane, "reload_policy", boom)
    r = c.post("/v1/agents", json={"agent_class": "triage", "identity": Agent("triage").did}, headers=H("op"))
    assert r.status_code == 422 and pol.read_text() == before and plane.policy.version == "test.1"


ZERO = "sha256:" + "0" * 64


def test_apply_proposal(env):
    c, plane = env["app"](admin_writes=True), env["plane"]
    r = c.post("/v1/policy/propose/apply", json={"agent_class": "writer", "proposal_digest": _digest(c), **SU()}, headers=H("op"))
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["mode"] == "enforce" and body["policy_version"] != "test.1"
    view = c.get("/v1/policy", headers=H("aud")).json()
    assert view["policy_version"] == body["policy_version"] == plane.policy.version
    assert view["agents"]["writer"]["mode"] == "enforce"
    # Merged into the existing grant: the observed capability is added, nothing is dropped.
    assert view["agents"]["writer"]["grant"]["capabilities"] == {"docs.read": ["get"], "docs.write": ["update"]}
    r = c.post("/v1/policy/propose/apply", json={"agent_class": "nobody", "proposal_digest": ZERO, **SU()}, headers=H("op"))
    assert r.status_code == 404


def test_apply_needs_observed_activity(env):
    c = env["app"](admin_writes=True)
    c.post("/v1/agents", json={"agent_class": "triage", "identity": Agent("triage").did}, headers=H("op"))
    r = c.post("/v1/policy/propose/apply", json={"agent_class": "triage", "proposal_digest": ZERO, **SU()}, headers=H("op"))
    assert r.status_code == 409 and "no observed activity" in r.json()["detail"]


# --- security review regressions ------------------------------------------------


def test_identity_already_bound_elsewhere_is_refused(env, monkeypatch):
    """Finding 1: an enforced agent's identity under a new observe class would escape its grant."""
    c, pol = env["app"](admin_writes=True), env["tmp"] / "policy.yaml"
    research = env["agents"][0]
    before = pol.read_text()
    r = c.post("/v1/agents", json={"agent_class": "loophole", "identity": research.did}, headers=H("op"))
    assert r.status_code == 409 and r.json()["detail"] == "identity is already bound to another agent class"
    assert research.did not in r.text and pol.read_text() == before
    # The CLI goes through the same function and refuses the same way.
    import argparse

    from aab import cli

    with pytest.raises(SystemExit):
        cli.cmd_enroll(argparse.Namespace(policy=str(pol), agent_class="loophole", identity=[research.did], description=""))
    assert pol.read_text() == before


def test_apply_refuses_a_proposal_other_than_the_reviewed_one(env):
    """Finding 2: apply enforces exactly the reviewed result, never a wider one."""
    c, pol, plane = env["app"](admin_writes=True), env["tmp"] / "policy.yaml", env["plane"]
    reviewed = _digest(c)
    env["decide"](env["agents"][1], capability="docs.delete", verb="delete")  # new activity after review
    before = pol.read_text()
    r = c.post("/v1/policy/propose/apply", json={"agent_class": "writer", "proposal_digest": reviewed, **SU()}, headers=H("op"))
    assert r.status_code == 409 and "review it again" in r.json()["detail"]
    assert pol.read_text() == before and plane.policy.version == "test.1"
    r = c.post("/v1/policy/propose/apply", json={"agent_class": "writer", "proposal_digest": ZERO, **SU()}, headers=H("op"))
    assert r.status_code == 409
    assert c.post("/v1/policy/propose/apply", json={"agent_class": "writer", "proposal_digest": "nope", **SU()}, headers=H("op")).status_code == 422


def test_digest_covers_the_merged_result(env):
    from aab.canonical import digest
    from aab.policy import _jsonable

    body = env["client"].get("/v1/policy/propose", params={"agent_class": "writer"}, headers=H("op")).json()
    assert body["proposed_grant"]["capabilities"] == {"docs.read": ["get"]}
    assert body["result"]["capabilities"] == {"docs.write": ["update"], "docs.read": ["get"]}
    assert body["proposal_digest"] == digest(_jsonable(body["result"]))
    assert body["proposal_digest"] != digest(_jsonable(body["proposed_grant"]))


@pytest.mark.parametrize("failure", ["oserror", "ledger"])
def test_failed_activation_leaves_no_partial_state(env, monkeypatch, failure):
    """Finding 3: any failure during activation keeps the old file, the old policy and no record."""
    from aab import engine
    from aab.ledger import LedgerError

    c, plane, pol = env["app"](admin_writes=True), env["plane"], env["tmp"] / "policy.yaml"
    before, head = pol.read_text(), plane.ledger.head
    if failure == "oserror":
        monkeypatch.setattr(engine, "load_policy", lambda _p: (_ for _ in ()).throw(OSError("disk gone")))
    else:
        real = plane.ledger.append

        def append(kind, body, *a, **kw):
            if (body.get("action") or {}).get("capability") == "aab.policy.activate":
                raise LedgerError("ledger is read-only")
            return real(kind, body, *a, **kw)

        monkeypatch.setattr(plane.ledger, "append", append)
    r = c.post("/v1/agents", json={"agent_class": "triage", "identity": Agent("triage").did}, headers=H("op"))
    assert r.status_code == 500 and r.json()["detail"] == "internal error" and "disk gone" not in r.text
    assert pol.read_text() == before
    assert plane.policy.version == "test.1" and "triage" not in plane.policy.agents
    assert plane.ledger.head == head
    assert not [p for p in env["tmp"].iterdir() if p.name.endswith(".tmp")]


def test_trailing_newline_in_a_class_name_is_refused_without_echo(env):
    """Findings 5 and 6: `$` let "name\\n" through; the 422 names the rule, not the input."""
    c, pol = env["app"](admin_writes=True), env["tmp"] / "policy.yaml"
    before = pol.read_text()
    r = c.post("/v1/agents", json={"agent_class": "zq-sneaky\n", "identity": Agent("x").did}, headers=H("op"))
    assert r.status_code == 422 and "agent_class name must be" in r.json()["detail"]
    assert "zq-sneaky" not in r.text and pol.read_text() == before


def test_stats_sql_counts_match_per_record_counts(tmp_path):
    """Finding 4: stats are counted in SQL; they must equal a count over every record."""
    env = _build(tmp_path)
    r, w, ghost = env["agents"]
    for i in range(30):
        env["decide"]([r, w, ghost][i % 3], capability=["db.read", "db.write", "docs.read", "x.y"][i % 4], verb="get")
    expect = {"allow": 0, "deny": 0, "escalate": 0, "would_deny": 0}
    deny_by, by_class = {}, {}
    from aab.attribution import attributed_principal
    from aab.views import deny_key

    for rec in env["plane"].ledger.iter_all():
        if rec["kind"] != "decision":
            continue
        d = rec["decision"]
        expect[d] += 1
        expect["would_deny"] += d == "allow" and rec.get("would_be") == "deny"
        if d == "deny":
            k = deny_key(rec.get("failed_axis"), rec.get("reason"))
            deny_by[k] = deny_by.get(k, 0) + 1
        # ghost's did:key is not bound to its class: filed as unverified:ghost (aab.attribution).
        cls = by_class.setdefault(attributed_principal(rec)["agent_class"], {"allow": 0, "deny": 0, "escalate": 0})
        cls[d] += 1
    body = env["client"].get("/v1/stats?hours=168", headers=H("op")).json()
    assert body["totals"] == expect and body["deny_by"] == deny_by and body["by_class"] == by_class
    assert "ghost" not in body["by_class"] and body["by_class"]["unverified:ghost"]["deny"] > 0
    assert sum(b["allow"] + b["deny"] + b["escalate"] for b in body["buckets"]) == 35


def _merge_doc(r, w):
    doc = _doc(r, w)
    doc["agents"]["writer"]["grant"] = {
        "capabilities": {"docs.write": ["update"]},
        "ceiling": "internal",
        "reach": ["internal"],
        "time": {"windows": [{"days": ["mon", "tue", "wed", "thu", "fri"], "hours": "07:00-19:00"}]},
        "budget": {"limit": "50", "currency": "EUR", "period": "day"},
        "escalate": {"above_amount": "20", "capabilities": {"email.send": ["send"]}},
        "tainted_escalate": ["email.send"],
    }
    return doc


def test_apply_keeps_every_safeguard(tmp_path):
    """Finding 8: applying a proposal must never drop escalation, tainted-content, time or budget rules."""
    r, w, ghost = Agent("research", "research-1"), Agent("writer", "writer-1"), Agent("ghost")
    env = _build(tmp_path, (r, w, ghost), _merge_doc(r, w))
    c = env["app"](admin_writes=True)
    res = c.post("/v1/policy/propose/apply", json={"agent_class": "writer", "proposal_digest": _digest(c), **SU()}, headers=H("op"))
    assert res.status_code == 200, res.text
    g = yaml.safe_load((tmp_path / "policy.yaml").read_text())["agents"]["writer"]["grant"]
    assert g["capabilities"] == {"docs.write": ["update"], "docs.read": ["get"]}
    assert g["time"] == {"windows": [{"days": ["mon", "tue", "wed", "thu", "fri"], "hours": "07:00-19:00"}]}
    assert g["escalate"] == {"above_amount": "20", "capabilities": {"email.send": ["send"]}}
    assert g["tainted_escalate"] == ["email.send"]
    assert g["budget"] == {"limit": "50", "currency": "EUR", "period": "day"}
    assert g["ceiling"] == "internal" and g["reach"] == ["internal"]


def test_cli_and_api_write_identical_policy_files(tmp_path, monkeypatch):
    import argparse

    from aab import cli

    agents = (Agent("research", "research-1"), Agent("writer", "writer-1"), Agent("ghost"))
    doc = _merge_doc(agents[0], agents[1])
    a, b = _build(tmp_path / "cli", agents, doc), _build(tmp_path / "api", agents, doc)
    ca = a["app"](admin_writes=True)
    monkeypatch.setattr(cli, "_call", lambda method, path, **kw: ca.request(method, path, headers=H("op"), **kw).json())
    cli.cmd_propose(argparse.Namespace(agent_class="writer", apply=True, policy=str(tmp_path / "cli" / "policy.yaml")))
    cb = b["app"](admin_writes=True)
    assert cb.post("/v1/policy/propose/apply", json={"agent_class": "writer", "proposal_digest": _digest(cb), **SU()}, headers=H("op")).status_code == 200
    assert (tmp_path / "cli" / "policy.yaml").read_text() == (tmp_path / "api" / "policy.yaml").read_text()
    assert a["plane"].policy.version == b["plane"].policy.version != "test.1"


# --- the console route ----------------------------------------------------------


def test_console_serves_static_files_with_security_headers(env):
    d = env["tmp"] / "console"
    d.mkdir()
    (d / "index.html").write_text("<!doctype html><title>Console</title>")
    (d / "console.js").write_text("export {};")
    (env["tmp"] / "secret.txt").write_text("nope")
    c = env["app"](console_dir=d)
    r = c.get("/console", follow_redirects=False)
    assert r.status_code == 307 and r.headers["location"] == "/console/"
    r = c.get("/console/")
    assert r.status_code == 200 and "Console" in r.text and r.headers["content-type"].startswith("text/html")
    for k, v in CONSOLE_HEADERS.items():
        assert r.headers[k] == v
    assert "script-src 'self'" in r.headers["content-security-policy"] and "frame-ancestors 'none'" in r.headers["content-security-policy"]
    js = c.get("/console/console.js")
    assert js.status_code == 200 and js.headers["content-type"].startswith("text/javascript")
    assert c.get("/console/missing.css").status_code == 404
    assert c.get("/console/..%2Fsecret.txt").status_code == 404
    assert c.get("/console/secret.txt").status_code == 404


def test_console_404_when_not_installed(env):
    c = env["app"](console_dir=env["tmp"] / "absent")
    r = c.get("/console/")
    assert r.status_code == 404 and r.headers["x-content-type-options"] == "nosniff"
