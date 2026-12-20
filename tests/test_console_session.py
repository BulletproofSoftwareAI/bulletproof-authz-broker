"""Console security baseline (admin consoles plan, Phase 0).

- Sign-in, sign-out and ledger export are signed control records naming the token.
- Only people's roles may sign in to the console; machine roles are refused.
- The idle limit comes from the node (AAB_CONSOLE_IDLE_MINUTES) through whoami and sign-in.
- State-changing requests a browser marks as cross-site are refused (defense in depth: the
  token is a header, so CSRF is already closed); requests from non-browsers pass.
"""

import json

import pytest

from aab.server import CROSS_SITE_REFUSED, cross_site_refusal, parse_idle_minutes, parse_origins
from test_console_api import H, _build


@pytest.fixture
def env(tmp_path):
    return _build(tmp_path)


def _console_records(plane, cap):
    return [r for r in plane.ledger.iter_kind("control") if (r.get("action") or {}).get("capability") == cap]


# --- sign-in and sign-out ---------------------------------------------------------


@pytest.mark.parametrize("tok,name,roles", [("op", "oncall", ["operator"]), ("appr", "alice", ["approver"]), ("aud", "auditor", ["auditor"])])
def test_signin_answers_whoami_and_is_recorded(env, tok, name, roles):
    c, plane = env["client"], env["plane"]
    r = c.post("/v1/console/signin", headers=H(tok))
    assert r.status_code == 200, r.text
    assert r.json() == {"name": name, "roles": roles, "node_id": plane.node_id, "admin_writes": False, "idle_timeout_s": 900}
    recs = _console_records(plane, "aab.console.signin")
    assert len(recs) == 1
    assert recs[0]["human_actor"] == name and recs[0]["roles"] == roles
    assert plane.ledger.verify()["ok"] is True


@pytest.mark.parametrize("tok", ["pep"])
def test_machine_roles_cannot_sign_in(env, tok):
    c, plane = env["client"], env["plane"]
    assert c.post("/v1/console/signin", headers=H(tok)).status_code == 403
    assert c.post("/v1/console/signout", headers=H(tok)).status_code == 403
    assert _console_records(plane, "aab.console.signin") == []


def test_signin_and_signout_need_a_token(env):
    c = env["client"]
    assert c.post("/v1/console/signin").status_code == 401
    assert c.post("/v1/console/signout", json={"cause": "user"}, headers=H("nope")).status_code == 401


@pytest.mark.parametrize("cause", ["user", "idle"])
def test_signout_records_its_cause(env, cause):
    c, plane = env["client"], env["plane"]
    r = c.post("/v1/console/signout", json={"cause": cause}, headers=H("aud"))
    assert r.status_code == 200, r.text
    recs = _console_records(plane, "aab.console.signout")
    assert [x["detail"] for x in recs] == [{"cause": cause}]
    assert recs[0]["decision_id"] == r.json()["recorded"]


def test_signout_refuses_an_unknown_cause(env):
    assert env["client"].post("/v1/console/signout", json={"cause": "forced"}, headers=H("aud")).status_code == 422


def test_console_records_change_no_state(env):
    # Negative control for "never enforced from": a sign-in or export freezes nothing.
    c, plane = env["client"], env["plane"]
    before = c.get("/v1/freezes", headers=H("op")).json()
    c.post("/v1/console/signin", headers=H("op"))
    c.get("/v1/ledger/export", headers=H("op"))
    assert c.get("/v1/freezes", headers=H("op")).json() == before


# --- export -------------------------------------------------------------------------


def test_export_is_recorded_and_lists_its_own_record(env):
    c, plane = env["client"], env["plane"]
    r = c.get("/v1/ledger/export", headers=H("aud"))
    assert r.status_code == 200
    recs = _console_records(plane, "aab.ledger.export")
    assert len(recs) == 1 and recs[0]["human_actor"] == "auditor"
    exported = [json.loads(line) for line in r.text.splitlines()]
    assert exported[-1]["decision_id"] == recs[0]["decision_id"]


def test_refused_export_is_not_recorded(env):
    c, plane = env["client"], env["plane"]
    assert c.get("/v1/ledger/export", headers=H("appr")).status_code == 403
    assert _console_records(plane, "aab.ledger.export") == []


# --- idle limit -----------------------------------------------------------------------


def test_idle_limit_comes_from_the_node(env):
    c = env["app"](console_idle_s=300)
    assert c.get("/v1/whoami", headers=H("op")).json()["idle_timeout_s"] == 300
    assert c.post("/v1/console/signin", headers=H("op")).json()["idle_timeout_s"] == 300


@pytest.mark.parametrize("value,seconds", [(None, 900), ("", 900), ("0", 0), ("5", 300), ("1440", 86400)])
def test_parse_idle_minutes(value, seconds):
    assert parse_idle_minutes(value) == seconds


@pytest.mark.parametrize("value", ["-1", "1441", "ten", "1.5"])
def test_parse_idle_minutes_refuses(value):
    with pytest.raises(ValueError):
        parse_idle_minutes(value)


# --- cross-site writes ------------------------------------------------------------------


def test_cross_site_write_is_refused(env):
    c, plane = env["client"], env["plane"]
    for site in ("cross-site", "same-site"):
        r = c.post("/v1/freeze", json={"agent_class": "research", "reason": "x"}, headers={**H("op"), "Sec-Fetch-Site": site})
        assert r.status_code == 403 and r.json()["detail"].startswith(CROSS_SITE_REFUSED)
    assert not plane.is_frozen("research", "research-1")


def test_same_origin_write_passes(env):
    c, plane = env["client"], env["plane"]
    r = c.post("/v1/freeze", json={"agent_class": "research", "reason": "x"}, headers={**H("op"), "Sec-Fetch-Site": "same-origin", "Origin": "http://testserver"})
    assert r.status_code == 200, r.text
    assert plane.is_frozen("research", "research-1")


def test_non_browser_write_passes(env):
    # The CLI, enforcement points and AgentXDR send neither header: negative control for over-blocking.
    c, plane = env["client"], env["plane"]
    assert c.post("/v1/freeze", json={"agent_class": "research", "reason": "x"}, headers=H("op")).status_code == 200


def test_old_browser_origin_must_match_host(env):
    c = env["client"]
    bad = c.post("/v1/console/signin", headers={**H("op"), "Origin": "http://evil.example"})
    assert bad.status_code == 403
    assert c.post("/v1/console/signin", headers={**H("op"), "Origin": "null"}).status_code == 403
    assert c.post("/v1/console/signin", headers={**H("op"), "Origin": "http://testserver"}).status_code == 200


def test_cross_site_reads_are_not_blocked(env):
    # GET is safe by definition here; CORS keeps another site from reading the answer.
    assert env["client"].get("/v1/policy", headers={**H("op"), "Sec-Fetch-Site": "cross-site"}).status_code == 200


def test_configured_origin_passes(env):
    c = env["app"](console_origins=frozenset({"http://dashboard.example:8080"}))
    hdr = {**H("op"), "Origin": "http://dashboard.example:8080", "Sec-Fetch-Site": "same-site"}
    assert c.post("/v1/console/signin", headers=hdr).status_code == 200
    hdr["Origin"] = "http://dashboard.example:8081"
    assert c.post("/v1/console/signin", headers=hdr).status_code == 403


def test_tls_front_door_needs_its_origin_configured(env):
    # A front door that terminates TLS relays plain http: the node sees scheme http and the
    # browser's Origin says https, with Host unchanged and Sec-Fetch-Site same-origin. The node
    # refuses that write unless the operator lists the origin (docs/OPERATIONS.md, "Console behind
    # a front door"); X-Forwarded-Proto from a peer the server does not trust changes nothing.
    hdr = {**H("op"), "Origin": "https://testserver", "Sec-Fetch-Site": "same-origin"}
    plain = env["client"]
    assert plain.post("/v1/console/signin", headers=hdr).status_code == 403
    assert plain.post("/v1/console/signin", headers={**hdr, "X-Forwarded-Proto": "https"}).status_code == 403
    configured = env["app"](console_origins=frozenset({"https://testserver"}))
    assert configured.post("/v1/console/signin", headers=hdr).status_code == 200
    # Listing the https origin lets nothing else in.
    assert configured.post("/v1/console/signin", headers={**hdr, "Origin": "https://evil.example"}).status_code == 403


def test_refusal_is_checked_before_authentication(env):
    # A cross-site request learns nothing about the token: it is refused first.
    r = env["client"].post("/v1/console/signin", headers={"Sec-Fetch-Site": "cross-site"})
    assert r.status_code == 403


@pytest.mark.parametrize(
    "headers,refused",
    [
        ({}, False),
        ({"origin": "http://h:1"}, False),
        ({"origin": "http://h:2"}, True),
        # Only the scheme the request arrived on (http here): no downgrade or cross-scheme pass.
        ({"origin": "https://h:1"}, True),
        ({"origin": "http://h:1/path"}, True),
        ({"origin": "http://h:1.evil"}, True),
        ({"sec-fetch-site": "none"}, False),
        # Sec-Fetch-Site never vouches for an Origin naming another host (round-2 review, N5).
        ({"sec-fetch-site": "same-origin", "origin": "http://other"}, True),
        ({"sec-fetch-site": "none", "origin": "https://evil.example"}, True),
        ({"sec-fetch-site": "same-origin", "origin": "null"}, True),
        ({"sec-fetch-site": "same-origin", "origin": "http://h:1"}, False),
        ({"sec-fetch-site": "same-site", "origin": "http://h:1"}, True),
        ({"origin": "http://h:1?x=1"}, True),
        ({"origin": "http://h:1#x"}, True),
        ({"origin": "http://user@h:1"}, True),
    ],
)
def test_cross_site_refusal_rules(headers, refused):
    hdrs = {"host": "h:1", **headers}
    assert (cross_site_refusal("POST", hdrs, frozenset()) is not None) is refused
    assert cross_site_refusal("GET", hdrs, frozenset()) is None


@pytest.mark.parametrize("value", ["http://a.example/x", "a.example", "ftp://a.example", "http://a.example?x=1"])
def test_parse_origins_refuses_non_origins(value):
    with pytest.raises(ValueError):
        parse_origins(value)


def test_parse_origins():
    assert parse_origins(" http://a.example:8080 , https://b.example ") == frozenset({"http://a.example:8080", "https://b.example"})
    assert parse_origins(None) == frozenset()


# --- review fixes: no flooding, normalized origins ------------------------------------


def test_repeated_signins_are_coalesced_per_token(env):
    # A read-only token cannot grow the signed ledger by signing in over and over.
    c, plane = env["client"], env["plane"]
    for _ in range(25):
        assert c.post("/v1/console/signin", headers=H("aud")).status_code == 200
    c.post("/v1/console/signin", headers=H("op"))
    recs = _console_records(plane, "aab.console.signin")
    assert sorted(r["human_actor"] for r in recs) == ["auditor", "oncall"]


def test_repeated_signouts_are_coalesced_and_answer_the_first_record(env):
    c, plane = env["client"], env["plane"]
    first = c.post("/v1/console/signout", json={"cause": "user"}, headers=H("aud")).json()["recorded"]
    for _ in range(10):
        assert c.post("/v1/console/signout", json={"cause": "unload"}, headers=H("aud")).json()["recorded"] == first
    assert len(_console_records(plane, "aab.console.signout")) == 1


@pytest.mark.parametrize("cause", ["unload", "error"])
def test_signout_accepts_page_and_error_causes(env, cause):
    c, plane = env["client"], env["plane"]
    assert c.post("/v1/console/signout", json={"cause": cause}, headers=H("op")).status_code == 200
    assert _console_records(plane, "aab.console.signout")[0]["detail"] == {"cause": cause}


def test_exports_are_spaced_per_token(env):
    c, plane = env["client"], env["plane"]
    assert c.get("/v1/ledger/export", headers=H("aud")).status_code == 200
    r = c.get("/v1/ledger/export", headers=H("aud"))
    assert r.status_code == 429
    assert c.get("/v1/ledger/export", headers=H("op")).status_code == 200  # another token is not held back
    assert len(_console_records(plane, "aab.ledger.export")) == 2


@pytest.mark.parametrize(
    "origin,host,refused",
    [
        ("https://x.example", "x.example:443", False),
        ("http://x.example", "x.example:80", False),
        ("HTTP://X.Example:8440", "x.example:8440", False),
        ("https://x.example", "x.example:80", True),
        ("http://[::1]:8440", "[::1]:8440", False),
        ("http://[::1]:8440", "[::1]:8441", True),
    ],
)
def test_origin_host_comparison_is_normalized(origin, host, refused):
    scheme = origin.split(":", 1)[0].lower()  # the request arrived on the Origin's own scheme here
    assert (cross_site_refusal("POST", {"host": host, "origin": origin}, frozenset(), scheme) is not None) is refused


def test_the_request_scheme_decides_not_the_origin_s():
    hdrs = {"host": "x.example", "origin": "http://x.example"}
    assert cross_site_refusal("POST", hdrs, frozenset(), "http") is None
    assert cross_site_refusal("POST", hdrs, frozenset(), "https") is not None


def test_a_header_sent_twice_is_refused():
    from starlette.datastructures import Headers

    two_origins = Headers(raw=[(b"host", b"h:1"), (b"origin", b"http://h:1"), (b"origin", b"http://evil")])
    assert "twice" in cross_site_refusal("POST", two_origins, frozenset())
    two_sites = Headers(raw=[(b"host", b"h:1"), (b"sec-fetch-site", b"same-origin"), (b"sec-fetch-site", b"cross-site")])
    assert "twice" in cross_site_refusal("POST", two_sites, frozenset())
    one = Headers(raw=[(b"host", b"h:1"), (b"origin", b"http://h:1"), (b"sec-fetch-site", b"same-origin")])
    assert cross_site_refusal("POST", one, frozenset()) is None


def test_a_configured_origin_passes_from_another_site():
    hdrs = {"host": "node:8440", "origin": "https://console.example", "sec-fetch-site": "same-site"}
    assert cross_site_refusal("POST", hdrs, frozenset({"https://console.example"})) is None
    assert cross_site_refusal("POST", hdrs, frozenset()) is not None


def test_signout_checks_the_token_before_the_body(env):
    c = env["client"]
    assert c.post("/v1/console/signout", content=b"{not json").status_code == 401
    assert c.post("/v1/console/signout", content=b"{not json", headers=H("aud")).status_code == 422
    assert c.post("/v1/console/signout", json={"cause": "bogus"}, headers=H("aud")).status_code == 422
    assert c.post("/v1/console/signout", content=b"x" * 5000, headers=H("aud")).status_code == 413
    assert c.post("/v1/console/signout", headers=H("aud")).status_code == 200


def test_a_burst_of_signins_records_once(env):
    from concurrent.futures import ThreadPoolExecutor

    c, plane = env["client"], env["plane"]
    with ThreadPoolExecutor(16) as pool:
        codes = list(pool.map(lambda _: c.post("/v1/console/signin", headers=H("aud")).status_code, range(32)))
    assert codes == [200] * 32
    assert len(_console_records(plane, "aab.console.signin")) == 1


def test_configured_origins_are_normalized():
    allowed = parse_origins("HTTPS://Dash.Example:443")
    assert allowed == frozenset({"https://dash.example"})
    assert cross_site_refusal("POST", {"host": "other", "origin": "https://dash.example", "sec-fetch-site": "same-site"}, allowed) is None
