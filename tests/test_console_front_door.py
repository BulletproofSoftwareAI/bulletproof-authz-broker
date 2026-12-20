"""The console behind a front door: base path, same-origin credentials, and what a read-only token can do.

A front door (a reverse proxy with its own cookie sign-in) serves the node under a prefix such as
``/authz`` and strips it before relaying. The node is told the prefix (AAB_CONSOLE_BASE_PATH) only so
the page it serves sends its API calls under it; the node's own routes do not move. The default (no
prefix, no ambient credentials) must not change.
"""

import hashlib
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from aab.auth import TokenEntry, TokenStore
from aab.federation import federation_router
from aab.server import DEFAULT_CONSOLE_DIR, create_app, parse_base_path, parse_console_credentials
from helpers import Agent, make_plane

TOKENS = {
    "pep": ("gateway", ["pep"]),
    "op": ("oncall", ["operator"]),
    "appr": ("alice", ["approver"]),
    "aud": ("readonly", ["auditor"]),
    "resp": ("contain", ["responder"]),
}


def H(tok):
    return {"Authorization": f"Bearer {tok}"}


def _store():
    return TokenStore([TokenEntry(name, hashlib.sha256(tok.encode()).digest(), frozenset(roles)) for tok, (name, roles) in TOKENS.items()])


def _doc(a: Agent) -> dict:
    return {
        "policy_version": "test.1",
        "agents": {
            "research": {
                "mode": "enforce",
                "identities": [a.did],
                "grant": {"capabilities": {"db.read": ["get"]}, "ceiling": "internal", "reach": ["internal"]},
            }
        },
    }


@pytest.fixture
def plane(tmp_path):
    return make_plane(tmp_path, _doc(Agent("research", "research-1")))


def client(plane, **kw):
    return TestClient(create_app(plane, _store(), extra_routers=(federation_router(plane),), **kw), raise_server_exceptions=False)


# --- base path and credentials: the default is unchanged ---------------------------------------


def test_default_page_is_served_byte_for_byte(plane):
    c = client(plane)
    r = c.get("/console/")
    assert r.status_code == 200
    assert r.content == (DEFAULT_CONSOLE_DIR / "index.html").read_bytes()
    assert '<meta name="bp-console-base" content="">' in r.text
    assert '<meta name="bp-console-credentials" content="omit">' in r.text
    r = c.get("/console", follow_redirects=False)
    assert r.status_code == 307 and r.headers["location"] == "/console/"


def test_base_path_and_credentials_are_written_into_the_page(plane):
    c = client(plane, console_base_path="/authz", console_credentials="same-origin")
    r = c.get("/console/")
    assert r.status_code == 200
    assert '<meta name="bp-console-base" content="/authz">' in r.text
    assert '<meta name="bp-console-credentials" content="same-origin">' in r.text
    assert 'content="">' not in r.text.split("<title>")[0].replace('name="bp-console-base" content="/authz">', "")
    # The same page under its explicit name, and the bare /console redirect, carry the prefix.
    assert c.get("/console/index.html").text == r.text
    r = c.get("/console", follow_redirects=False)
    assert r.status_code == 307 and r.headers["location"] == "/authz/console/"
    # Other files are served unchanged.
    assert c.get("/console/kit.js").content == (DEFAULT_CONSOLE_DIR / "kit.js").read_bytes()
    # The node's own routes do not move: the front door strips the prefix.
    assert c.get("/health").status_code == 200
    assert c.get("/authz/health").status_code == 404


def test_a_page_without_the_placeholders_is_served_unchanged(plane, tmp_path):
    d = tmp_path / "own-console"
    d.mkdir()
    page = b"<!doctype html><title>Own</title>"
    (d / "index.html").write_bytes(page)
    c = client(plane, console_dir=d, console_base_path="/authz", console_credentials="same-origin")
    assert c.get("/console/").content == page


def test_a_page_that_is_not_utf8_is_served_unchanged_not_a_500(plane, tmp_path):
    d = tmp_path / "own-console"
    d.mkdir()
    page = "<!doctype html><title>Café console</title>".encode("latin-1")  # 0xe9 is not UTF-8
    (d / "index.html").write_bytes(page)
    c = client(plane, console_dir=d, console_base_path="/authz", console_credentials="same-origin")
    r = c.get("/console/")
    assert (r.status_code, r.content) == (200, page)


@pytest.mark.parametrize("value", ["", None, "  ", "/authz", "/a/b", "/a-b_c~1.2", "/x" * 100])
def test_base_path_accepts(value):
    assert parse_base_path(value) == (value or "").strip()


@pytest.mark.parametrize(
    "value",
    ["/", "authz", "/authz/", "//evil.example", "/..", "/.", "/a/../b", "/a b", "/a?x", "/a#x", '/a"><script>', "/.hidden", "/" + "x" * 65, "/x" * 200,
     "/authz\n/foo", "/a/b\n/c"],
)
def test_base_path_refuses(value, plane):
    with pytest.raises(ValueError):
        parse_base_path(value)
    with pytest.raises(ValueError):
        create_app(plane, _store(), console_base_path=value)


def test_credentials_offer_only_omit_and_same_origin(plane):
    assert parse_console_credentials(None) == "omit"
    assert parse_console_credentials("") == "omit"
    assert parse_console_credentials("same-origin") == "same-origin"
    for bad in ("include", "SAME-ORIGIN", "same-origin;", "cors"):
        with pytest.raises(ValueError):
            parse_console_credentials(bad)
        with pytest.raises(ValueError):
            create_app(plane, _store(), console_credentials=bad)


def test_the_node_never_reads_a_cookie(plane):
    """Same-origin credentials add a gate at the front door; at the node a cookie grants nothing."""
    c = client(plane, console_base_path="/authz", console_credentials="same-origin")
    c.cookies.set("bp_session", "signed-in")
    assert c.get("/v1/policy").status_code == 401
    assert c.get("/v1/policy", headers={"Cookie": "session=x; Authorization=Bearer aud"}).status_code == 401
    assert c.post("/v1/console/signin", headers={"Sec-Fetch-Site": "same-origin"}).status_code == 401
    assert c.get("/v1/policy", headers=H("aud")).status_code == 200


def test_same_origin_writes_still_pass_and_cross_site_writes_are_still_refused(plane):
    c = client(plane, console_base_path="/authz", console_credentials="same-origin")
    ok = c.post("/v1/console/signin", headers={**H("aud"), "Sec-Fetch-Site": "same-origin", "Origin": "http://testserver"})
    assert ok.status_code == 200 and ok.json()["roles"] == ["auditor"]
    bad = c.post("/v1/console/signin", headers={**H("aud"), "Sec-Fetch-Site": "cross-site", "Origin": "https://evil.example"})
    assert bad.status_code == 403 and bad.json()["detail"].startswith("cross-site request refused")


# --- every answer is uncacheable and unsniffable; no slash redirects -------------------------


@pytest.mark.parametrize(
    "method,path,headers",
    [
        ("GET", "/health", {}),
        ("GET", "/v1/policy", H("aud")),
        ("GET", "/v1/whoami", H("aud")),
        ("GET", "/v1/policy", {}),  # 401
        ("GET", "/v1/escalations", H("aud")),  # 403
        ("GET", "/v1/nothing-here", {}),  # 404
        ("POST", "/v1/freeze", {"Sec-Fetch-Site": "cross-site"}),  # refused before routing
        ("GET", "/console/", {}),
    ],
)
def test_every_answer_is_no_store_and_nosniff(plane, method, path, headers):
    r = client(plane).request(method, path, headers=headers)
    assert r.headers["cache-control"] == "no-store", (path, r.status_code)
    assert r.headers["x-content-type-options"] == "nosniff", (path, r.status_code)
    assert "set-cookie" not in r.headers


def test_an_internal_error_is_no_store_and_nosniff(plane, monkeypatch):
    def boom(*_a, **_k):
        raise RuntimeError("boom")

    monkeypatch.setattr("aab.views.policy_view", boom)
    r = client(plane).get("/v1/policy", headers=H("aud"))
    assert r.status_code == 500 and r.json()["detail"] == "internal error"
    assert (r.headers["cache-control"], r.headers["x-content-type-options"]) == ("no-store", "nosniff")


@pytest.mark.parametrize("path", ["/v1/escalations/", "/v1/policy/", "/v1/whoami/", "/health/"])
def test_a_trailing_slash_is_not_found_not_a_redirect(plane, path):
    r = client(plane).get(path, headers=H("bogus"), follow_redirects=False)
    assert r.status_code == 404 and "location" not in r.headers


# --- what an auditor-only (read-only) token can do -------------------------------------------

#: Every route that is not a plain read, as "METHOD path", by what keeps it from changing the node. A new POST, PUT,
#: PATCH or DELETE route fails test_every_state_changing_route_is_classified until it is listed here
#: (and in docs/OPERATIONS.md, "Which writes AAB_ADMIN_WRITES covers").
ADMIN_WRITES = {
    # Change the policy file or the token set: off unless AAB_ADMIN_WRITES=1 (403 with the CLI command).
    "POST /v1/agents": "operator",
    "POST /v1/policy/propose/apply": "operator",
    "POST /v1/tokens/reload": "operator",
}
ROLE_GATED = {
    # Stay on with admin writes off: the `aab` CLI makes these calls over the API (so writes off must
    # not take them away), they are incident response or a person's approval rather than a change of
    # configuration, and each is a signed control record. An auditor token can call none of them.
    "POST /v1/freeze": "operator or responder (containment; AgentXDR's machine contract)",
    "POST /v1/unfreeze": "operator (step-up) or responder (its own freezes)",
    "POST /v1/instances/release": "operator, step-up",
    "POST /v1/tokens/{name}/revoke": "operator, step-up (an emergency)",
    "POST /v1/policy/reload": "operator (activates the file the host wrote: how `aab enroll` takes effect)",
    "POST /v1/escalations/{escalation_id}/approve": "approver (a person's decision)",
    "POST /v1/escalations/{escalation_id}/reject": "approver (a person's decision)",
    "POST /v1/federation/discover": "operator (fetches peers' signed cards into quarantine and reputation)",
}
DATA_PLANE = {
    # The enforcement points' calls: pep only.
    "POST /v1/decide": "pep",
    "POST /v1/credentials/redeem": "pep",
    "POST /v1/observations": "pep",
    "POST /v1/outages": "pep",
}
NO_BEARER = {
    # No token: verifies a signature and changes nothing, or is checked by the sending peer's signature.
    "POST /v1/decisions/verify": "public; verifies signatures only",
    "POST /v1/federation/reports": "a peer's signed report",
}
CONSOLE_RECORDS = {
    # Any console role, auditor included: they only add a coalesced signed record of the sign-in or out.
    "POST /v1/console/signin": "operator, approver or auditor",
    "POST /v1/console/signout": "operator, approver or auditor",
}
CLASSIFIED = {**ADMIN_WRITES, **ROLE_GATED, **DATA_PLANE, **NO_BEARER, **CONSOLE_RECORDS}


def _routes(routes):
    for route in routes:
        inner = getattr(route, "original_router", None)  # an included router (FastAPI wraps it)
        if inner is not None:
            yield from _routes(inner.routes)
        else:
            yield route


def _writes(app):
    """Every state-changing route as "METHOD path", so a second method on a listed path (say
    DELETE /v1/freeze) is a new entry that must be classified too."""
    out = set()
    for route in _routes(app.routes):
        for method in set(getattr(route, "methods", None) or ()) - {"GET", "HEAD", "OPTIONS"}:
            out.add(f"{method} {route.path}")
    return out


def test_route_listing_sees_included_routers(plane):
    paths = {getattr(r, "path", None) for r in _routes(client(plane).app.routes)}
    assert {"/v1/federation/cards", "/v1/federation/discover", "/v1/decide"} <= paths


def test_every_state_changing_route_is_classified(plane):
    assert _writes(client(plane).app) == set(CLASSIFIED)
    assert len(CLASSIFIED) == sum(map(len, (ADMIN_WRITES, ROLE_GATED, DATA_PLANE, NO_BEARER, CONSOLE_RECORDS)))


def _call(route):
    """("POST", "/v1/tokens/oncall/revoke") from a "METHOD path" key."""
    method, path = route.split(" ", 1)
    return method, path.replace("{name}", "oncall").replace("{escalation_id}", "esc-1")


@pytest.mark.parametrize("route", sorted(set(ADMIN_WRITES) | set(ROLE_GATED) | set(DATA_PLANE)))
@pytest.mark.parametrize("admin_writes", [False, True])
def test_an_auditor_token_changes_nothing(plane, route, admin_writes):
    """With writes on or off, a read-only token is refused on every write before anything runs."""
    c = client(plane, admin_writes=admin_writes)
    head = plane.ledger.head
    r = c.request(*_call(route), json={}, headers=H("aud"))
    assert r.status_code == 403 and r.json()["detail"] == "token lacks the required role", (route, r.text)
    assert plane.ledger.head == head


@pytest.mark.parametrize("route", sorted(ADMIN_WRITES))
def test_admin_writes_off_refuse_an_operator_with_the_cli(plane, route):
    c = client(plane)
    head = plane.ledger.head
    r = c.request(*_call(route), json={}, headers=H("op"))
    assert r.status_code == 403 and r.json()["detail"] == "admin writes are disabled on this node" and r.json()["cli"]
    assert plane.ledger.head == head


def test_an_auditor_token_reads_what_the_console_shows(plane):
    c = client(plane)
    for path in ("/v1/whoami", "/v1/policy", "/v1/stats", "/v1/spend", "/v1/freezes", "/v1/peps", "/v1/tokens",
                 "/v1/feed", "/v1/ledger/verify", "/v1/federation/quarantine"):
        assert c.get(path, headers=H("aud")).status_code == 200, path
    r = c.post("/v1/console/signin", json={}, headers=H("aud"))
    assert r.status_code == 200 and r.json()["roles"] == ["auditor"] and r.json()["admin_writes"] is False


def test_the_console_role_map_gives_an_auditor_no_write_control():
    """console.js disables every write control for a token without the role that call needs."""
    js = (Path(DEFAULT_CONSOLE_DIR) / "console.js").read_text(encoding="utf-8")
    start = js.index("auditor: [")
    auditor_caps = js[start:js.index("]", start)]
    for write_cap in ("freeze", "reload", "apply", "enroll", "discover", "release", "revoke", "tokens-reload", "approve"):
        assert f'"{write_cap}"' not in auditor_caps, write_cap
