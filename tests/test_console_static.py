"""Static checks on the console (src/aab/console): what the CSP and the token-handling rules require.

No server is started. These pin the properties a reviewer would otherwise have to re-read the files for:
no inline script or style (the broker serves the console under ``script-src 'self'; style-src 'self'``),
nothing loaded from another host, the API token never persisted in the browser, and every endpoint the
client calls is one the broker serves.
"""

from __future__ import annotations

import re
from html.parser import HTMLParser
from pathlib import Path

import pytest

CONSOLE = Path(__file__).resolve().parent.parent / "src" / "aab" / "console"
FILES = ("index.html", "console.css", "kit.js", "console.js")
SCRIPTS = ("kit.js", "console.js")

# Endpoints in v0.1.0 (src/aab/server.py, src/aab/federation.py) plus the console contract.
KNOWN_ENDPOINTS = {
    "/health",
    "/v1/whoami",
    "/v1/console/signin",
    "/v1/console/signout",
    "/v1/policy",
    "/v1/stats",
    "/v1/spend",
    "/v1/freezes",
    "/v1/peps",
    "/v1/tokens",
    "/v1/ledger/export",
    "/v1/ledger/verify",
    "/v1/policy/propose",
    "/v1/policy/propose/apply",
    "/v1/policy/reload",
    "/v1/agents",
    "/v1/feed",
    "/v1/replay",
    "/v1/records/{id}",
    "/v1/freeze",
    "/v1/unfreeze",
    "/v1/escalations",
    "/v1/escalations/{id}/approve",
    "/v1/escalations/{id}/reject",
    "/v1/decisions/verify",
    "/v1/federation/quarantine",
    "/v1/federation/discover",
}


def read(name: str) -> str:
    return (CONSOLE / name).read_text(encoding="utf-8")


def strip_js_comments(src: str) -> str:
    # Only comments that open a line or follow whitespace: "*/*" in an Accept header is not a comment.
    src = re.sub(r"(?m)(^|[ \t])/\*.*?\*/", r"\1", src, flags=re.S)
    return re.sub(r"(?m)^\s*//.*$", "", src)


@pytest.mark.parametrize("name", FILES)
def test_file_exists_and_is_not_empty(name: str) -> None:
    assert (CONSOLE / name).is_file(), name
    assert len(read(name)) > 500, name


class _Collector(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.scripts: list[tuple[dict, str]] = []
        self.styles = 0
        self.style_attrs: list[str] = []
        self.event_attrs: list[str] = []
        self.links: list[dict] = []
        self._in_script: dict | None = None
        self._buf: list[str] = []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if "style" in a:
            self.style_attrs.append(tag)
        self.event_attrs += [k for k in a if k.lower().startswith("on")]
        if tag == "script":
            self._in_script, self._buf = a, []
        elif tag == "style":
            self.styles += 1
        elif tag == "link":
            self.links.append(a)

    def handle_endtag(self, tag):
        if tag == "script" and self._in_script is not None:
            self.scripts.append((self._in_script, "".join(self._buf)))
            self._in_script = None

    def handle_data(self, data):
        if self._in_script is not None:
            self._buf.append(data)


def test_index_has_no_inline_script_style_or_handlers() -> None:
    c = _Collector()
    c.feed(read("index.html"))
    # The kit first, then the console; both deferred, so they run in that order.
    assert [attrs.get("src") for attrs, _ in c.scripts] == list(SCRIPTS)
    for attrs, body in c.scripts:
        assert "defer" in attrs, attrs
        assert body.strip() == "", "inline script body"
    assert c.styles == 0, "inline <style> block"
    assert c.style_attrs == [], f"style= attributes on {c.style_attrs}"
    assert c.event_attrs == [], f"inline event handlers {c.event_attrs}"
    assert [l.get("href") for l in c.links if l.get("rel") == "stylesheet"] == ["console.css"]


@pytest.mark.parametrize("name", SCRIPTS)
def test_js_builds_no_inline_style_attributes(name: str) -> None:
    # innerHTML strings with style="" are blocked by style-src 'self'; the script must use classes or CSSOM.
    js = strip_js_comments(read(name))
    assert not re.search(r"""style\s*=\s*\\?["']""", js), "console.js writes an inline style attribute"
    assert "setAttribute(\"style\"" not in js and "setAttribute('style'" not in js
    assert not re.search(r"""\son[a-z]+\s*=\s*\\?["']""", js), f"{name} writes an inline event handler"
    assert "eval(" not in js and "new Function" not in js


@pytest.mark.parametrize("name", FILES)
def test_no_external_hosts(name: str) -> None:
    text = read(name)
    urls = re.findall(r"""https?://[^\s"'`)<>]+""", text)
    # The only absolute URL allowed is the SVG namespace, which is an identifier, not a fetch.
    assert [u for u in urls if not u.startswith("http://www.w3.org/")] == [], urls
    assert "@import" not in text
    assert not re.search(r"""(?:src|href)\s*=\s*["']//""", text), "protocol-relative URL"


@pytest.mark.parametrize("name", SCRIPTS)
def test_token_is_never_persisted(name: str) -> None:
    js = strip_js_comments(read(name))
    for banned in ("localStorage", "sessionStorage", "document.cookie", "indexedDB", "caches."):
        assert banned not in js, banned


def test_only_the_kit_sends_requests() -> None:
    kit = strip_js_comments(read("kit.js"))
    assert 'credentials: "omit"' in kit, "fetch must not send ambient credentials"
    assert 'redirect: "error"' in kit and 'cache: "no-store"' in kit
    assert "fetch(" not in strip_js_comments(read("console.js")), "the console sends through KIT.send only"


def test_idle_sign_out_uses_the_nodes_limit_and_is_recorded() -> None:
    js = strip_js_comments(read("console.js"))
    assert "SESSION.start(me.idle_timeout_s)" in js
    assert 'recordSignout(token, "idle")' in js
    assert 'signOut("You signed out.", "user")' in js


def test_every_called_endpoint_is_known() -> None:
    js = strip_js_comments(read("console.js"))
    called = set(re.findall(r"""["'](/(?:v1/[A-Za-z0-9_/{}.-]*|health))["']""", js))
    assert called, "no endpoint paths found"
    assert called <= KNOWN_ENDPOINTS, sorted(called - KNOWN_ENDPOINTS)
    # The core views each depend on at least these.
    for must in ("/v1/console/signin", "/v1/console/signout", "/v1/feed", "/v1/policy", "/v1/stats", "/v1/escalations", "/v1/ledger/verify"):
        assert must in called, must


def test_apply_sends_the_reviewed_proposal_digest() -> None:
    js = strip_js_comments(read("console.js"))
    assert re.search(r"P\.proposeApply, \{ body: \{ agent_class: k, proposal_digest: prop\.proposal_digest \} \}", js)
    assert "The proposed grant changed since you opened it. Review the new proposal." in js


def test_proposal_diff_compares_current_grant_with_merged_result() -> None:
    js = strip_js_comments(read("console.js"))
    assert "grantLines(prop.result" in js, "the diff must compare against the merged grant the broker returns"
    assert "grantLines(prop.proposed_grant" not in js
    assert "Applying replaces the whole grant" not in js, "the old removal warning is gone; removal is a bug"
    assert "bug: would be removed" in js


def test_server_strings_go_through_escape() -> None:
    assert "const esc = KIT.esc;" in read("console.js")
    # The kit's escape covers the five HTML-significant characters.
    kit = read("kit.js")
    m = re.search(r"const ESCAPES = .*", kit)
    assert m and all(ch in m.group(0) for ch in ("&amp;", "&lt;", "&gt;", "&quot;", "&#39;"))
    assert "/[&<>\"']/g" in kit
