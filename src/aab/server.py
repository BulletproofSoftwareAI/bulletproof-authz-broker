"""The PDP's HTTP API (FastAPI).

Public: ``GET /health``, ``GET /.well-known/aab-node.json`` (node identity
and published signed agent cards), ``POST /v1/decisions/verify`` (verify any
portable decision; it only checks signatures).

Everything else needs a bearer token with the right role (see :mod:`aab.auth`).
Internal errors return a generic message and a reference id; the detail stays
in the PDP log (PRD §7, broker self-security). Request validation errors name
the field and the rule, never echo the rejected value.
"""

from __future__ import annotations

import asyncio
import hmac
import json
import os
import re
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Literal, Optional
from urllib.parse import urlsplit

import yaml
from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, RedirectResponse, Response, StreamingResponse
from pydantic import BaseModel, ConfigDict, Field, field_validator
from starlette.concurrency import run_in_threadpool

from . import __version__
from . import views
from .auth import MACHINE_ROLES, ROLES, AuthConfigError, TokenStore, format_utc, same_token
from .broker import BrokerError, CredentialBroker, backend_from_env
from .crypto import SigningKey
from .detection import advisor_from_env
from .engine import CONSOLE_SIGNIN_CAP, CONSOLE_SIGNOUT_CAP, LEDGER_EXPORT_CAP, ControlPlane, PepCaller
from .ids import reference_id
from .ledger import Ledger, now_iso
from .logsafe import get_logger, lg
from .models import DecideRequest
from .observe import EnrollError, apply_proposal, enroll_agent, proposal_digest, propose_grant
from .peers import PortableDecisionError, verify_portable_decision
from .policy import PolicyError, dump_policy, write_policy_text
from .siem import emitter_from_env

DEFAULT_CONSOLE_DIR = Path(__file__).resolve().parent / "console"
CONSOLE_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; "
        "font-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}
_CONSOLE_FILE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}\.(html|css|js|svg|png|ico|woff2)$")
_CONSOLE_TYPES = {
    "html": "text/html; charset=utf-8",
    "css": "text/css; charset=utf-8",
    "js": "text/javascript; charset=utf-8",
    "svg": "image/svg+xml",
    "png": "image/png",
    "ico": "image/x-icon",
    "woff2": "font/woff2",
}
WRITES_DISABLED = "admin writes are disabled on this node"
#: Step-up (re-enter your own token and type a reason) for destructive changes by a person.
STEP_UP_REQUIRED = "step-up required"
STEP_UP_REFUSED = "step-up refused"
STEP_UP_REASON_MIN, STEP_UP_REASON_MAX = 8, 500
CROSS_SITE_REFUSED = "cross-site request refused"
#: Roles that may sign in to the console (machine roles such as pep or responder may not).
CONSOLE_ROLES = ("approver", "auditor", "operator")
#: Idle sign-out default for the console, in seconds (AAB_CONSOLE_IDLE_MINUTES overrides it).
DEFAULT_CONSOLE_IDLE_S = 15 * 60
_SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
_DEFAULT_PORTS = {"http": ":80", "https": ":443"}
#: One sign-in or sign-out record per token per this many seconds; repeats within it are answered
#: but not recorded again, so a read-only token cannot flood the signed ledger.
CONSOLE_RECORD_COALESCE_S = 60.0
#: One ledger export per token per this many seconds (each export is recorded).
EXPORT_MIN_INTERVAL_S = 10.0
#: Roles that read the feed, its stream and the ledger export.
FEED_ROLES = ("auditor", "operator")
#: An idle feed stream sleeps this long between polls; a long response re-checks its token at
#: least this often (revoked, expired or reloaded away ends it).
FEED_IDLE_S = 0.5
#: A ledger export re-checks its token every this many records as well.
EXPORT_CHECK_EVERY = 1000


def normalize_origin(scheme: str, netloc: str) -> str:
    """``scheme://host[:port]`` lower-cased, with the scheme's default port dropped."""
    scheme, netloc = scheme.lower(), netloc.lower()
    default = _DEFAULT_PORTS.get(scheme)
    if default and netloc.endswith(default):
        netloc = netloc[: -len(default)]
    return f"{scheme}://{netloc}"


def _all(headers, name: str) -> list[str]:
    """Every value of one request header (Starlette's Headers, or a plain mapping in tests)."""
    if hasattr(headers, "getlist"):
        return list(headers.getlist(name))
    value = headers.get(name)
    return [] if value is None else [value]


def _origin_of(value: str) -> Optional[str]:
    """``scheme://host[:port]`` normalized, or None for anything that is not exactly an origin."""
    try:
        parts = urlsplit(value)
    except ValueError:
        return None
    if parts.scheme not in ("http", "https") or not parts.netloc or parts.path or parts.query or parts.fragment or "@" in parts.netloc:
        return None
    return normalize_origin(parts.scheme, parts.netloc)


def cross_site_refusal(method: str, headers, allowed_origins: frozenset[str], scheme: str = "http") -> Optional[str]:
    """Why a state-changing request looks cross-site, or None to let it through.

    Defense in depth: the API takes its token from the Authorization header, which a cross-site
    form cannot set, so CSRF is already closed. On a write: ``Origin`` or ``Sec-Fetch-Site`` sent
    twice is refused; an ``Origin`` an operator configured (AAB_CONSOLE_ORIGINS, for a console
    behind a proxy that rewrites Host; nothing in the request can add to them) passes; otherwise
    ``Sec-Fetch-Site`` must be ``same-origin`` or ``none`` when present, and an ``Origin``, when
    present, must be exactly this host on the scheme the request arrived on (``scheme``: the
    connection's, or X-Forwarded-Proto only where the server is told to trust it). A browser's
    ``Sec-Fetch-Site`` never vouches for an ``Origin`` that names another host or scheme. A
    request with neither header did not come from a web page (the aab CLI, an enforcement point,
    AgentXDR) and passes.
    """
    if method.upper() in _SAFE_METHODS:
        return None
    origins, sites = _all(headers, "origin"), _all(headers, "sec-fetch-site")
    if len(origins) > 1 or len(sites) > 1:
        return f"{CROSS_SITE_REFUSED} (header sent twice)"
    origin = _origin_of(origins[0]) if origins else None
    if origins and origin is None:
        return f"{CROSS_SITE_REFUSED} (Origin)"
    if origin is not None and origin in allowed_origins:
        return None
    if sites and sites[0] not in ("same-origin", "none"):
        return f"{CROSS_SITE_REFUSED} (Sec-Fetch-Site: {sites[0][:20]})"
    if origin is None:
        return None
    host = headers.get("host") or ""
    if host and origin == normalize_origin(scheme, host):
        return None
    return f"{CROSS_SITE_REFUSED} (Origin)"


def parse_origins(value: Optional[str]) -> frozenset[str]:
    """AAB_CONSOLE_ORIGINS: comma-separated exact origins (scheme://host[:port]), no paths."""
    out = set()
    for item in (value or "").split(","):
        item = item.strip()
        if not item:
            continue
        parts = urlsplit(item)
        if parts.scheme not in ("http", "https") or not parts.netloc or parts.path or parts.query or parts.fragment:
            raise ValueError(f"not an origin (scheme://host[:port]): {item!r}")
        out.add(normalize_origin(parts.scheme, parts.netloc))
    return frozenset(out)


#: One segment of AAB_CONSOLE_BASE_PATH: URL-safe characters only, so the value needs no escaping
#: in the page or in a URL, and never a "." or ".." segment.
_BASE_SEGMENT = re.compile(r"\A[A-Za-z0-9_~-][A-Za-z0-9._~-]{0,63}\Z")
#: The fetch credentials modes a deployment may choose for the console (never "include").
CONSOLE_CREDENTIALS = ("omit", "same-origin")
#: The two placeholders in the console's index.html that the node fills in when it serves the page.
_BASE_META = '<meta name="bp-console-base" content="">'
_CREDENTIALS_META = '<meta name="bp-console-credentials" content="omit">'


def parse_base_path(value: Optional[str]) -> str:
    """AAB_CONSOLE_BASE_PATH: the path a front door serves this node under, e.g. ``/authz``.

    Empty (the default) means the node is reached at the root, as before. Otherwise ``/`` and one
    or more segments of URL-safe characters, no trailing slash, no ``.`` or ``..``. The front door
    strips the prefix before it relays a request: the node's own routes do not move. The console
    page is told the prefix (index.html's ``bp-console-base`` meta tag) and sends every API call under it.
    """
    value = (value or "").strip()
    if not value:
        return ""
    if not value.startswith("/") or value.endswith("/") or len(value) > 256:
        raise ValueError(f"AAB_CONSOLE_BASE_PATH must be empty or /segment[/segment...] with no trailing slash: {value!r}")
    for seg in value[1:].split("/"):
        if not _BASE_SEGMENT.match(seg) or seg in (".", ".."):
            raise ValueError(f"AAB_CONSOLE_BASE_PATH has a segment that is not URL-safe: {value!r}")
    return value


def parse_console_credentials(value: Optional[str]) -> str:
    """AAB_CONSOLE_CREDENTIALS: ``omit`` (the default) or ``same-origin``.

    ``same-origin`` lets the console's requests carry the cookies of its own origin, for a front
    door whose own sign-in is a cookie and which asks for it on every path it relays here. The
    node never reads a cookie: every API call still needs the bearer token. ``include`` (cookies
    to another origin) is not offered.
    """
    value = (value or "").strip() or "omit"
    if value not in CONSOLE_CREDENTIALS:
        raise ValueError(f"AAB_CONSOLE_CREDENTIALS must be one of {', '.join(CONSOLE_CREDENTIALS)}: {value!r}")
    return value


def parse_idle_minutes(value: Optional[str]) -> int:
    """AAB_CONSOLE_IDLE_MINUTES: whole minutes, 0 turns idle sign-out off, at most 24 hours."""
    if value is None or value.strip() == "":
        return DEFAULT_CONSOLE_IDLE_S
    minutes = int(value)
    if not 0 <= minutes <= 1440:
        raise ValueError("AAB_CONSOLE_IDLE_MINUTES must be 0 to 1440")
    return minutes * 60


class WritesDisabled(Exception):
    """A write endpoint was called on a node without AAB_ADMIN_WRITES=1."""

    def __init__(self, cli: str):
        super().__init__(WRITES_DISABLED)
        self.cli = cli

logger = get_logger(__name__)


class _Body(BaseModel):
    model_config = ConfigDict(extra="forbid")


def _no_view_label(v: Optional[str]) -> Optional[str]:
    # "unverified:<name>" is a view label, never a name an agent can use.
    if v is not None and v.startswith("unverified:"):
        raise ValueError("must not start with 'unverified:'")
    return v


class StepUp(_Body):
    """The caller's own token, re-entered, and a typed reason; checked on this request only.

    Lengths are checked by :func:`check_step_up` (403), not here, so a bad step-up is
    always refused the same way. The token is never stored or logged.
    """

    token: str = Field("", max_length=4096)
    reason: str = Field("", max_length=4096)


class FreezeBody(_Body):
    agent_instance: Optional[str] = Field(None, max_length=200)
    agent_class: Optional[str] = Field(None, max_length=128)
    reason: str = Field("", max_length=500)
    step_up: Optional[StepUp] = None  # required to unfreeze with an operator token

    _labels = field_validator("agent_instance", "agent_class")(_no_view_label)


class InstanceReleaseBody(_Body):
    agent_instance: str = Field(..., min_length=1, max_length=200)
    reason: str = Field("", max_length=500)
    owner: Optional[str] = Field(None, min_length=1, max_length=512)  # identity subject to hand the name to
    step_up: Optional[StepUp] = None  # required

    _labels = field_validator("agent_instance", "owner")(_no_view_label)


class RedeemBody(_Body):
    decision_id: str = Field(..., max_length=100)
    credential_id: str = Field(..., max_length=100)


class SignoutBody(_Body):
    #: user: signed out; idle: the idle limit passed; unload: the page was closed or reloaded;
    #: error: the console could not load after signing in.
    cause: Literal["user", "idle", "unload", "error"] = "user"


class NoteBody(_Body):
    note: str = Field("", max_length=500)


class ObservationBody(_Body):
    decision_id: Optional[str] = Field(None, max_length=100)
    type: str = Field(..., min_length=1, max_length=64, pattern=r"^[a-z0-9_.-]+$")
    detail: dict = Field(default_factory=dict)


class EnrollBody(_Body):
    agent_class: str = Field(..., min_length=1, max_length=128)
    identity: str = Field(..., min_length=1, max_length=1024)
    description: Optional[str] = Field(None, max_length=200)


class ApplyBody(_Body):
    agent_class: str = Field(..., min_length=1, max_length=128)
    # The digest of the "result" grant GET /v1/policy/propose showed the operator.
    proposal_digest: str = Field(..., pattern=r"^sha256:[0-9a-f]{64}$")
    step_up: Optional[StepUp] = None  # required


class TokenRevokeBody(_Body):
    step_up: Optional[StepUp] = None  # required


class TokensReloadBody(_Body):
    reason: str = Field("", max_length=500)


class OutageBody(_Body):
    started_at: str = Field(..., max_length=64)
    ended_at: Optional[str] = Field(None, max_length=64)
    denied_count: int = Field(0, ge=0)
    consequential_denied: int = Field(0, ge=0)
    error: str = Field("", max_length=200)


def _small(detail: dict, limit: int = 8192) -> dict:
    text = json.dumps(detail, default=str)
    if len(text) > limit:
        raise HTTPException(413, "detail too large")
    return json.loads(text)


def role_dependency(*allowed: str):
    """FastAPI dependency: a bearer token holding one of ``allowed`` roles.

    A token that matches but is revoked (a signed revocation in the ledger) or past its
    ``expires_at`` is refused with 401 and says which.
    """

    def dep(request: Request) -> PepCaller:
        header = request.headers.get("authorization", "")
        token = header[7:].strip() if header[:7].lower() == "bearer " else None
        entry = request.app.state.tokens.authenticate(token)
        if entry is None:
            raise HTTPException(401, "missing or invalid bearer token", headers={"WWW-Authenticate": "Bearer"})
        plane = request.app.state.plane
        if plane.is_token_revoked(entry.fingerprint):
            raise HTTPException(401, "token revoked; ask an operator for a new one", headers={"WWW-Authenticate": "Bearer"})
        if entry.expired(plane.clock()):
            raise HTTPException(
                401, f"token expired at {format_utc(entry.expires_at)}; ask an operator for a new one", headers={"WWW-Authenticate": "Bearer"}
            )
        last_used = getattr(request.app.state, "token_last_used", None)
        if last_used is not None:
            last_used[entry.name] = now_iso()
        if not entry.roles & set(allowed):
            raise HTTPException(403, "token lacks the required role")
        return PepCaller(entry.name, entry.roles, entry.sha256)

    return dep


#: The 403 for an unfreeze with operator power and no step-up. Before step-up existed, some
#: AgentXDR installs contained agents with an operator (or operator+responder) token; such a
#: token now steps up like a person, so a machine caller must hold responder only.
UNFREEZE_STEP_UP_REQUIRED = (
    f"{STEP_UP_REQUIRED}: unfreezing with a token that holds operator needs your own token re-entered "
    "and a reason (step_up.token, step_up.reason); a machine caller such as AgentXDR must use a "
    "responder-only token, which lifts a responder's freeze without a step-up"
)


def check_step_up(
    caller: PepCaller, step_up: Optional[StepUp], *, required: bool = True, required_detail: Optional[str] = None
) -> Optional[str]:
    """The one step-up check: the typed reason (stripped) if ``step_up`` holds, else 403.

    Holds when ``step_up.token`` is the very token this request authenticated with (compared by
    stored hash, in constant time; another valid token is refused) and the reason is 8 to 500
    characters after stripping. Absent and not ``required``: None. The token is never stored
    or logged; the reason goes into the signed control record.
    """
    if step_up is None:
        if required:
            raise HTTPException(
                403, required_detail or f"{STEP_UP_REQUIRED}: re-enter your own token and type a reason (step_up.token, step_up.reason)"
            )
        return None
    if caller.token_sha256 is None or not same_token(step_up.token, caller.token_sha256):
        logger.warning("step-up refused for %s: the re-entered token is not the caller's", lg(caller.name))
        raise HTTPException(403, f"{STEP_UP_REFUSED}: the re-entered token is not the token this request was made with")
    reason = step_up.reason.strip()
    if not STEP_UP_REASON_MIN <= len(reason) <= STEP_UP_REASON_MAX:
        raise HTTPException(403, f"{STEP_UP_REFUSED}: the reason must be {STEP_UP_REASON_MIN} to {STEP_UP_REASON_MAX} characters")
    return reason


def _one_reason(body_reason: str, step_reason: Optional[str]) -> str:
    """The reason to record: the step-up's, which a separate ``reason`` field may repeat but not contradict."""
    if step_reason is None:
        return body_reason
    if body_reason.strip() and body_reason.strip() != step_reason:
        raise HTTPException(422, "give the reason once: step_up.reason is recorded, and reason, if sent, must match it")
    return step_reason


def create_app(
    plane: ControlPlane,
    tokens: TokenStore,
    extra_routers: tuple = (),
    *,
    admin_writes: bool = False,
    console_dir: Optional[str | os.PathLike] = None,
    console_idle_s: int = DEFAULT_CONSOLE_IDLE_S,
    console_origins: frozenset[str] = frozenset(),
    export_min_interval_s: float = EXPORT_MIN_INTERVAL_S,
    tokens_path: Optional[str | os.PathLike] = None,
    console_base_path: str = "",
    console_credentials: str = "omit",
) -> FastAPI:
    console_base_path = parse_base_path(console_base_path)
    console_credentials = parse_console_credentials(console_credentials)
    app = FastAPI(
        title="Agent Authorization Broker",
        version=__version__,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        # No automatic slash redirect: a request for /v1/escalations/ is a 404, not a 307 that
        # names a URL before any token was checked.
        redirect_slashes=False,
    )
    app.state.plane = plane
    app.state.tokens = tokens
    # The file POST /v1/tokens/reload re-reads (AAB_TOKENS_FILE); None: nothing to reload.
    app.state.tokens_path = Path(tokens_path) if tokens_path else None
    # When each token was last accepted, in memory only: empty again after a restart.
    app.state.token_last_used = {}
    tokens_lock = threading.Lock()
    app.state.admin_writes = admin_writes
    app.state.console_idle_s = console_idle_s
    app.state.console_origins = frozenset(console_origins)
    console_last: dict[tuple[str, str], tuple[float, str]] = {}
    console_key_locks: dict[tuple[str, str], threading.Lock] = {}
    console_last_lock = threading.Lock()  # guards the two dicts only, never held across a write

    def console_record_once(name: str, kind: str, window_s: float, write: Callable[[], str]) -> tuple[str, bool]:
        """(record id, written now): ``write()`` runs unless this token has a ``kind`` record under
        ``window_s`` old. The check, the write and the note are one step under that (token, kind)'s
        own lock, so a burst of concurrent requests records once, while other tokens' sign-ins and
        exports never queue behind a slow signed write."""
        key = (name, kind)
        with console_last_lock:
            key_lock = console_key_locks.setdefault(key, threading.Lock())
        with key_lock:
            with console_last_lock:
                hit = console_last.get(key)
            if hit and time.monotonic() - hit[0] < window_s:
                return hit[1], False
            record_id = write()
            with console_last_lock:
                console_last[key] = (time.monotonic(), record_id)
            return record_id, True

    def caller_ended(caller: PepCaller, allowed: tuple[str, ...]) -> Optional[str]:
        """Why an authenticated caller may no longer be served, or None while its token still holds.

        For responses that outlive the request that authenticated them (the feed stream, a
        ledger export): the token was revoked or has expired, or a reload dropped it (no entry
        with its name and stored hash any more) or left it without any of ``allowed``.
        """
        entry = app.state.tokens.get(caller.name)
        if entry is None or caller.token_sha256 is None or not hmac.compare_digest(entry.sha256, caller.token_sha256):
            return "token no longer in the tokens file"
        if plane.is_token_revoked(entry.fingerprint):
            return "token revoked"
        if entry.expired(plane.clock()):
            return "token expired"
        if not entry.roles & set(allowed):
            return "token lacks the required role"
        return None

    console_root = Path(console_dir) if console_dir else DEFAULT_CONSOLE_DIR
    policy_write_lock = threading.Lock()

    @app.exception_handler(RequestValidationError)
    async def _validation(_req: Request, exc: RequestValidationError) -> JSONResponse:
        errors = [
            {"loc": [str(p) for p in e.get("loc", ())][:8], "type": e.get("type"), "msg": str(e.get("msg", ""))[:200]}
            for e in exc.errors()[:20]
        ]
        return JSONResponse(status_code=422, content={"detail": errors})

    @app.middleware("http")
    async def _refuse_cross_site_writes(request: Request, call_next):
        why = cross_site_refusal(request.method, request.headers, app.state.console_origins, request.url.scheme)
        if why is not None:
            response = JSONResponse(status_code=403, content={"detail": why})
        else:
            response = await call_next(request)
        # Every answer, not only the console's files: nothing the API returns (policy, ledger
        # records, token metadata) is kept by a browser or proxy cache, and nothing is sniffed.
        response.headers.setdefault("Cache-Control", "no-store")
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        return response

    @app.exception_handler(WritesDisabled)
    async def _writes_disabled(_req: Request, exc: WritesDisabled) -> JSONResponse:
        return JSONResponse(status_code=403, content={"detail": WRITES_DISABLED, "cli": exc.cli})

    @app.exception_handler(Exception)
    async def _internal(_req: Request, exc: Exception) -> JSONResponse:
        ref = reference_id()
        logger.error("internal error (reference %s): %s: %s", ref, type(exc).__name__, lg(exc, 2000))
        # Starlette runs this outside the http middleware: the two headers are set here too.
        return JSONResponse(status_code=500, content={"detail": "internal error", "reference": ref},
                            headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"})

    role = role_dependency

    @app.get("/health")
    def health() -> dict:
        seq, head = plane.ledger.head
        return {
            "status": "ok",
            "service": "aab",
            "version": __version__,
            "node_id": plane.node_id,
            "policy_version": plane.policy.version,
            "ledger": {"seq": seq, "head": head},
        }

    @app.get("/.well-known/aab-node.json")
    def node_document() -> dict:
        body = {
            "type": "aab-node",
            "node_id": plane.node_id,
            "kid": plane.key.kid,
            "public_key": plane.key.public_b64u,
            "version": __version__,
            # Phase 3 discovery: the signed cards this node publishes.
            "cards": plane.federation.published_cards() if getattr(plane, "federation", None) else [],
        }
        body["signature"] = plane.key.sign(body)
        return body

    @app.post("/v1/decide")
    async def decide(req: DecideRequest, caller: PepCaller = Depends(role("pep"))) -> dict:
        return await run_in_threadpool(plane.decide, req, caller)

    @app.post("/v1/decisions/verify")
    def verify_decision(decision: dict) -> dict:
        try:
            verify_portable_decision(decision, plane.peers, self_node=plane.node_id)
            return {"valid": True, "node_id": decision.get("node_id")}
        except PortableDecisionError as exc:
            return {"valid": False, "reason": str(exc)}

    @app.post("/v1/credentials/redeem")
    def redeem(body: RedeemBody, caller: PepCaller = Depends(role("pep"))) -> JSONResponse:
        try:
            pending, cred = plane.broker.redeem(body.credential_id, body.decision_id, caller.name)
        except BrokerError as exc:
            plane.record_observation(caller, body.decision_id, "credential.refused", {"reason": str(exc)})
            raise HTTPException(409, str(exc)) from None
        plane.record_observation(
            caller,
            body.decision_id,
            "credential.issued",
            {"ref": pending.ref, "ttl_s": pending.ttl_s, "lease": bool(cred.lease_id)},
        )
        return JSONResponse(
            {"credential": cred.material, "expires_at": cred.expires_at, "inject": pending.inject},
            headers={"Cache-Control": "no-store"},
        )

    @app.post("/v1/observations")
    def observation(body: ObservationBody, caller: PepCaller = Depends(role("pep"))) -> dict:
        rec = plane.record_observation(caller, body.decision_id, body.type, _small(body.detail))
        return {"recorded": rec["decision_id"], "seq": rec["seq"]}

    @app.post("/v1/outages")
    def outage(body: OutageBody, caller: PepCaller = Depends(role("pep"))) -> dict:
        rec = plane.record_outage(caller, body.model_dump())
        return {"recorded": rec["decision_id"], "seq": rec["seq"]}

    @app.get("/v1/feed")
    def feed(after_seq: int = Query(0, ge=0), limit: int = Query(100, ge=1, le=1000), _c: PepCaller = Depends(role("auditor", "operator"))) -> dict:
        records = plane.ledger.tail(after_seq, limit)
        return {"records": records, "next_after_seq": records[-1]["seq"] if records else after_seq}

    @app.get("/v1/feed/stream")
    async def feed_stream(request: Request, after_seq: int = Query(0, ge=0), caller: PepCaller = Depends(role(*FEED_ROLES))):
        async def gen():
            last = after_seq
            while not await request.is_disconnected():
                # Checked before every batch, and at least every FEED_IDLE_S while idle: a token
                # revoked, expired or reloaded away mid-stream gets nothing more.
                ended = caller_ended(caller, FEED_ROLES)
                if ended is not None:
                    logger.info("feed stream for %s ended: %s", lg(caller.name), ended)
                    yield f"event: end\ndata: {json.dumps({'reason': ended})}\n\n"
                    return
                records = await run_in_threadpool(plane.ledger.tail, last, 200)
                for r in records:
                    last = r["seq"]
                    yield f"id: {last}\nevent: record\ndata: {json.dumps(r, separators=(',', ':'))}\n\n"
                if not records:
                    yield ": keep-alive\n\n"
                    await asyncio.sleep(FEED_IDLE_S)

        return StreamingResponse(gen(), media_type="text/event-stream", headers={"Cache-Control": "no-store"})

    @app.get("/v1/replay")
    def replay(
        agent_instance: Optional[str] = Query(None, max_length=200),
        agent_class: Optional[str] = Query(None, max_length=128),
        limit: int = Query(1000, ge=1, le=10000),
        _c: PepCaller = Depends(role("auditor", "operator")),
    ) -> dict:
        if bool(agent_instance) == bool(agent_class):
            raise HTTPException(400, "give exactly one of agent_instance or agent_class")
        records = plane.ledger.replay(agent_instance=agent_instance, agent_class=agent_class, limit=limit)
        return {"records": records, "count": len(records)}

    @app.get("/v1/ledger/verify")
    def ledger_verify(_c: PepCaller = Depends(role("auditor", "operator"))) -> dict:
        return plane.ledger.verify()

    @app.get("/v1/records/{record_id}")
    def record(record_id: str, _c: PepCaller = Depends(role("auditor", "operator"))) -> dict:
        rec = plane.ledger.get(record_id)
        if rec is None:
            raise HTTPException(404, "no such record")
        return rec

    def _freeze(body: FreezeBody, caller: PepCaller, unfreeze: bool) -> dict:
        # A responder token (an automated responder such as AgentXDR) may freeze,
        # and lift only its own freezes; holding operator as well lifts that limit.
        responder = "operator" not in caller.roles
        # Lifting a freeze with operator power is a person's destructive change: step-up, for any
        # token holding operator (operator+responder included). A responder-only token keeps the
        # 0.4.0 machine contract (no step-up), and so does a freeze.
        step_reason = check_step_up(
            caller, body.step_up, required=unfreeze and not responder, required_detail=UNFREEZE_STEP_UP_REQUIRED
        )
        try:
            return plane.freeze(
                actor=caller.name,
                agent_instance=body.agent_instance,
                agent_class=body.agent_class,
                reason=_one_reason(body.reason, step_reason),
                unfreeze=unfreeze,
                responder=responder,
                step_up=step_reason is not None,
            )
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from None
        except PermissionError as exc:
            raise HTTPException(403, str(exc)) from None

    @app.post("/v1/instances/release")
    def release_instance(body: InstanceReleaseBody, caller: PepCaller = Depends(role("operator"))) -> dict:
        """Free an instance name taken by the wrong agent; its next verified use owns it."""
        reason = _one_reason(body.reason, check_step_up(caller, body.step_up))
        try:
            return plane.release_instance(actor=caller.name, agent_instance=body.agent_instance, reason=reason, owner=body.owner, step_up=True)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from None

    @app.post("/v1/freeze")
    def freeze(body: FreezeBody, caller: PepCaller = Depends(role("operator", "responder"))) -> dict:
        return _freeze(body, caller, unfreeze=False)

    @app.post("/v1/unfreeze")
    def unfreeze(body: FreezeBody, caller: PepCaller = Depends(role("operator", "responder"))) -> dict:
        return _freeze(body, caller, unfreeze=True)

    @app.get("/v1/escalations")
    def escalations(status: Optional[str] = Query("pending", pattern=r"^(pending|approved|rejected|used)$"), _c: PepCaller = Depends(role("approver", "operator"))) -> dict:
        return {"escalations": plane.ledger.list_escalations(status)}

    @app.get("/v1/escalations/{escalation_id}")
    def escalation(escalation_id: str, _c: PepCaller = Depends(role("approver", "operator"))) -> dict:
        esc = plane.ledger.get_escalation(escalation_id)
        if esc is None:
            raise HTTPException(404, "no such escalation")
        return esc

    def _decide_esc(escalation_id: str, approve: bool, body: NoteBody, caller: PepCaller) -> dict:
        try:
            return plane.decide_escalation(escalation_id, approve=approve, actor=caller.name, note=body.note)
        except KeyError:
            raise HTTPException(404, "no such escalation") from None
        except ValueError as exc:
            raise HTTPException(409, str(exc)) from None

    @app.post("/v1/escalations/{escalation_id}/approve")
    def approve(escalation_id: str, body: NoteBody = NoteBody(), caller: PepCaller = Depends(role("approver"))) -> dict:
        return _decide_esc(escalation_id, True, body, caller)

    @app.post("/v1/escalations/{escalation_id}/reject")
    def reject(escalation_id: str, body: NoteBody = NoteBody(), caller: PepCaller = Depends(role("approver"))) -> dict:
        return _decide_esc(escalation_id, False, body, caller)

    @app.post("/v1/policy/reload")
    def reload_policy(caller: PepCaller = Depends(role("operator"))) -> dict:
        try:
            with policy_write_lock:
                p = plane.reload_policy(caller.name)
        except (PolicyError, ValueError) as exc:
            # The previous policy stays active; the operator gets the reason.
            raise HTTPException(422, f"policy rejected; previous policy still active: {exc}") from None
        return {"policy_version": p.version, "policy_digest": p.digest}

    def proposal_for(agent_class: str) -> dict:
        """The proposal, plus the merged grant that applying it would enforce and that grant's digest."""
        proposal = propose_grant(plane.ledger.iter_class(agent_class), agent_class, plane.policy)
        doc = apply_proposal(plane.policy.raw, agent_class, proposal["proposed_grant"])
        result = doc["agents"][agent_class]["grant"]
        return {**proposal, "result": result, "proposal_digest": proposal_digest(result)}

    @app.get("/v1/policy/propose")
    def propose(agent_class: str = Query(..., max_length=128), _c: PepCaller = Depends(role("operator"))) -> dict:
        if plane.policy.agent(agent_class) is None:
            raise HTTPException(404, "agent class is not enrolled")
        return proposal_for(agent_class)

    # --- console read models ------------------------------------------------

    @app.get("/v1/whoami")
    def whoami(caller: PepCaller = Depends(role(*sorted(ROLES)))) -> dict:
        return {
            "name": caller.name,
            "roles": sorted(caller.roles),
            "node_id": plane.node_id,
            "admin_writes": app.state.admin_writes,
            "idle_timeout_s": app.state.console_idle_s,
        }

    @app.post("/v1/console/signin")
    def console_signin(caller: PepCaller = Depends(role(*sorted(ROLES)))) -> dict:
        """The console's sign-in: who this token is, recorded as a signed control record."""
        if not caller.roles & set(CONSOLE_ROLES):
            machine = sorted(caller.roles & MACHINE_ROLES) or sorted(caller.roles)
            raise HTTPException(
                403,
                f"console sign-in refused: {', '.join(machine)} is a machine role; "
                "sign in with a person's own operator, approver or auditor token",
            )
        console_record_once(
            caller.name, "signin", CONSOLE_RECORD_COALESCE_S,
            lambda: plane.record_console_event(actor=caller.name, roles=caller.roles, capability=CONSOLE_SIGNIN_CAP, verb="signin")["decision_id"],
        )
        return whoami(caller)

    @app.post("/v1/console/signout")
    async def console_signout(request: Request, caller: PepCaller = Depends(role(*CONSOLE_ROLES))) -> dict:
        """The console's sign-out (by the person, or after the idle limit), recorded.

        The body is read after the token is checked, so a caller without one learns nothing from a
        malformed body (401, never 422)."""
        raw = await request.body()
        if len(raw) > 4096:
            raise HTTPException(413, "body too large")
        try:
            body = SignoutBody.model_validate_json(raw) if raw.strip() else SignoutBody()
        except ValueError:
            raise HTTPException(422, "body must be {\"cause\": \"user\" | \"idle\" | \"unload\" | \"error\"}") from None

        def write() -> str:
            return plane.record_console_event(
                actor=caller.name, roles=caller.roles, capability=CONSOLE_SIGNOUT_CAP, verb="signout", detail={"cause": body.cause}
            )["decision_id"]

        record_id, _ = await run_in_threadpool(console_record_once, caller.name, "signout", CONSOLE_RECORD_COALESCE_S, write)
        return {"recorded": record_id}

    @app.get("/v1/policy")
    def policy_read(_c: PepCaller = Depends(role("operator", "auditor"))) -> dict:
        return views.policy_view(plane.policy)

    @app.get("/v1/stats")
    def stats(hours: int = Query(24, ge=1, le=168), _c: PepCaller = Depends(role("operator", "auditor"))) -> dict:
        now = datetime.now(timezone.utc)  # ledger timestamps are wall-clock UTC
        return views.stats_view(plane.ledger.decision_counts(views.window_start(now, hours)), now, hours)

    @app.get("/v1/spend")
    def spend(_c: PepCaller = Depends(role("operator", "auditor"))) -> dict:
        return views.spend_view(plane.policy, dict(plane.state.spend), plane.clock())

    @app.get("/v1/freezes")
    def freezes(_c: PepCaller = Depends(role("operator", "auditor"))) -> dict:
        st = plane.state
        return views.freezes_view(plane.ledger.iter_kind("control"), set(st.frozen_classes), set(st.frozen_instances))

    @app.get("/v1/peps")
    def peps(_c: PepCaller = Depends(role("operator", "auditor"))) -> dict:
        since = views.window_start(datetime.now(timezone.utc), 24)
        names = [e.name for e in app.state.tokens.entries if "pep" in e.roles]
        return views.peps_view(names, *plane.ledger.pep_counts(since))

    @app.get("/v1/tokens")
    def tokens_read(_c: PepCaller = Depends(role("operator", "auditor"))) -> dict:
        st = plane.state
        current = app.state.tokens
        freezes = None
        if any("responder" in e.roles for e in current.entries):
            freezes = views.freezes_view(plane.ledger.iter_kind("control"), set(st.frozen_classes), set(st.frozen_instances))
        body = views.tokens_view(current.entries, app.state.token_last_used, revoked=dict(st.revoked_tokens), now=plane.clock(), freezes=freezes)
        body["admin_writes"] = app.state.admin_writes
        body["reloadable"] = app.state.tokens_path is not None
        return body

    @app.get("/v1/ledger/export")
    def ledger_export(caller: PepCaller = Depends(role("operator", "auditor"))) -> StreamingResponse:
        # Recorded before the first byte goes out, so the export lists its own record; one per token
        # per interval, checked and recorded in one step.
        _, written = console_record_once(
            caller.name, "export", export_min_interval_s,
            lambda: plane.record_console_event(actor=caller.name, roles=caller.roles, capability=LEDGER_EXPORT_CAP, verb="export")["decision_id"],
        )
        if not written:
            raise HTTPException(429, "one ledger export every few seconds per token; try again shortly")
        def lines():
            checked = time.monotonic()
            for i, rec in enumerate(plane.ledger.iter_all()):
                if i % EXPORT_CHECK_EVERY == 0 or time.monotonic() - checked >= FEED_IDLE_S:
                    checked = time.monotonic()
                    ended = caller_ended(caller, FEED_ROLES)
                    if ended is not None:
                        # A last line that is not a record, so no tool takes the cut-off file as whole.
                        logger.warning("ledger export for %s stopped: %s", lg(caller.name), ended)
                        yield json.dumps({"export_aborted": ended}, separators=(",", ":")) + "\n"
                        return
                yield json.dumps(rec, sort_keys=True, separators=(",", ":")) + "\n"

        name = f"aab-ledger-{plane.node_id[-8:]}.jsonl"
        return StreamingResponse(
            lines(),
            media_type="application/x-ndjson",
            headers={"Content-Disposition": f'attachment; filename="{name}"', "Cache-Control": "no-store"},
        )

    # --- admin writes (operator; off unless AAB_ADMIN_WRITES=1) ---------------

    def admin_writer(cli: str) -> Callable:
        check_role = role("operator")

        def dep(request: Request) -> PepCaller:
            caller = check_role(request)
            if not app.state.admin_writes:
                raise WritesDisabled(cli)
            return caller

        return dep

    def write_policy(mutate: Callable[[dict], dict], actor: str, *, reason: str = "", step_up: bool = False):
        """Edit the policy file and activate it; on any failure the old file and policy stay."""
        with policy_write_lock:
            path = plane.policy_path
            old_text = path.read_text(encoding="utf-8")
            doc = mutate(yaml.safe_load(old_text))  # may refuse (409) before anything is written
            try:
                dump_policy(doc, path)
                return plane.reload_policy(actor, reason=reason, step_up=step_up)
            except BaseException as exc:
                # Whatever failed (validation, I/O, the ledger), put the previous file back. The
                # engine records before it swaps, so the previous policy is still the active one.
                try:
                    write_policy_text(path, old_text)
                except OSError as restore_exc:
                    logger.error("could not restore the policy file after a failed write: %s", lg(restore_exc, 500))
                if isinstance(exc, (PolicyError, ValueError)):
                    raise HTTPException(422, f"policy rejected; previous policy still active: {exc}") from None
                raise

    @app.post("/v1/agents")
    def enroll(body: EnrollBody, caller: PepCaller = Depends(admin_writer("aab enroll <agent-class> --identity <binding>"))) -> dict:
        def mutate(doc: dict) -> dict:
            if body.agent_class in (doc.get("agents") or {}):
                raise HTTPException(409, "agent class is already enrolled")
            try:
                return enroll_agent(doc, body.agent_class, [body.identity], body.description or "")
            except EnrollError as exc:
                raise HTTPException(409, str(exc)) from None

        p = write_policy(mutate, caller.name)
        return {"policy_version": p.version, "agent_class": body.agent_class, "mode": p.agents[body.agent_class].mode}

    @app.post("/v1/policy/propose/apply")
    def apply(body: ApplyBody, caller: PepCaller = Depends(admin_writer("aab propose <agent-class> --apply"))) -> dict:
        reason = check_step_up(caller, body.step_up)
        if plane.policy.agent(body.agent_class) is None:
            raise HTTPException(404, "agent class is not enrolled")
        proposal = propose_grant(plane.ledger.iter_class(body.agent_class), body.agent_class, plane.policy)
        if not proposal["observed_actions"]:
            raise HTTPException(409, "no observed activity for this class; there is nothing to build a grant from")

        def mutate(doc: dict) -> dict:
            if body.agent_class not in (doc.get("agents") or {}):
                raise HTTPException(409, "the policy file no longer enrolls this class; reload and retry")
            out = apply_proposal(doc, body.agent_class, proposal["proposed_grant"])
            # Enforce exactly what the operator reviewed, never something wider.
            if proposal_digest(out["agents"][body.agent_class]["grant"]) != body.proposal_digest:
                raise HTTPException(409, "the proposal changed since it was reviewed; review it again")
            return out

        p = write_policy(mutate, caller.name, reason=reason, step_up=True)
        return {"policy_version": p.version, "agent_class": body.agent_class, "mode": p.agents[body.agent_class].mode}

    # --- API tokens: host mints; the node reloads (guarded) and revokes (not guarded) ---

    @app.post("/v1/tokens/reload")
    def tokens_reload(
        body: TokensReloadBody = TokensReloadBody(),
        caller: PepCaller = Depends(admin_writer("restart the broker to load the tokens file, or set AAB_ADMIN_WRITES=1")),
    ) -> dict:
        """Re-read AAB_TOKENS_FILE without a restart; a bad file is refused and the current set stays."""
        path = app.state.tokens_path
        if path is None:
            raise HTTPException(409, "this node was not started with a tokens file (AAB_TOKENS_FILE); there is nothing to reload")
        with tokens_lock:
            try:
                new = TokenStore.load(path)
            except AuthConfigError as exc:
                raise HTTPException(422, f"tokens file rejected; previous tokens still active: {exc}") from None
            except yaml.YAMLError as exc:
                mark = getattr(exc, "problem_mark", None)
                where = f" (line {mark.line + 1})" if mark is not None else ""
                # Not the parser's message: it quotes the offending line, which may hold a hash.
                raise HTTPException(422, f"tokens file rejected; previous tokens still active: not valid YAML{where}") from None
            except (OSError, UnicodeDecodeError) as exc:
                raise HTTPException(422, f"tokens file rejected; previous tokens still active: cannot read it ({type(exc).__name__})") from None
            except (TypeError, ValueError) as exc:  # TokenStore.load maps these; never a 500 here
                raise HTTPException(422, f"tokens file rejected; previous tokens still active: a value cannot be read ({type(exc).__name__})") from None
            if not new.entries:
                raise HTTPException(422, "tokens file rejected; previous tokens still active: it lists no tokens")
            old = {e.name: e for e in app.state.tokens.entries}
            fresh = {e.name: e for e in new.entries}
            detail = {
                "added": sorted(set(fresh) - set(old)),
                "removed": sorted(set(old) - set(fresh)),
                "changed": sorted(n for n in set(old) & set(fresh) if old[n] != fresh[n]),
                "count": len(fresh),
            }
            if not (detail["added"] or detail["removed"] or detail["changed"]):
                # Nothing changed: the active set already is the file's, so nothing is recorded.
                return {**detail, "unchanged": True, "recorded": None}
            # Record first, then swap: no token set is ever active without its record.
            rec = plane.record_tokens_reload(actor=caller.name, reason=body.reason.strip(), detail=detail)
            app.state.tokens = new
            for gone in [n for n in app.state.token_last_used if n not in fresh]:
                app.state.token_last_used.pop(gone, None)
        return {**detail, "unchanged": False, "recorded": rec["decision_id"]}

    @app.post("/v1/tokens/{name}/revoke")
    def token_revoke(name: str, body: TokenRevokeBody = TokenRevokeBody(), caller: PepCaller = Depends(role("operator"))) -> dict:
        """Revoke a token now (an emergency, so not behind AAB_ADMIN_WRITES); step-up required."""
        reason = check_step_up(caller, body.step_up)
        entry = app.state.tokens.get(name) if len(name) <= 100 else None
        if entry is None:
            raise HTTPException(404, "no such token")
        try:
            rec = plane.revoke_token(actor=caller.name, name=entry.name, fingerprint=entry.fingerprint, roles=entry.roles, reason=reason, step_up=True)
        except ValueError as exc:
            raise HTTPException(409, str(exc)) from None
        return {"revoked": entry.name, "recorded": rec["decision_id"], "own_token": entry.name == caller.name}

    # --- the console (static files, same origin) ------------------------------

    @app.get("/console", include_in_schema=False)
    def console_root_redirect() -> RedirectResponse:
        # A trailing slash makes the page's relative asset URLs resolve under /console/; behind a
        # front door that strips AAB_CONSOLE_BASE_PATH, the browser's URL carries that prefix.
        return RedirectResponse(f"{console_base_path}/console/", status_code=307, headers=CONSOLE_HEADERS)

    @app.get("/console/", include_in_schema=False)
    def console_index() -> Response:
        return console_file("index.html")

    def fill_index(page: bytes) -> bytes:
        """index.html with this deployment's base path and credentials mode in its two meta tags.

        Both values were validated at startup (URL-safe characters only), so they need no escaping.
        A page without the placeholders (an AAB_CONSOLE_DIR of its own) is served unchanged, in
        whatever encoding it is in: the replacement works on bytes, so it never decodes the page.
        """
        page = page.replace(_BASE_META.encode("ascii"),
                            f'<meta name="bp-console-base" content="{console_base_path}">'.encode("ascii"), 1)
        return page.replace(_CREDENTIALS_META.encode("ascii"),
                            f'<meta name="bp-console-credentials" content="{console_credentials}">'.encode("ascii"), 1)

    @app.get("/console/{name}", include_in_schema=False)
    def console_file(name: str) -> Response:
        m = _CONSOLE_FILE.match(name)
        f = console_root / name
        if not m or not f.is_file():
            return JSONResponse({"detail": "not found"}, status_code=404, headers=CONSOLE_HEADERS)
        body = f.read_bytes()
        if name == "index.html":
            body = fill_index(body)
        return Response(body, media_type=_CONSOLE_TYPES[m.group(1)], headers=CONSOLE_HEADERS)

    for router in extra_routers:
        app.include_router(router)
    return app


def app_from_env() -> FastAPI:
    """Build the app from environment (used by ``aab serve`` and uvicorn --factory)."""
    key = SigningKey.load(os.environ["AAB_SIGNING_KEY"])
    ledger = Ledger(os.environ.get("AAB_LEDGER_PATH", "aab-ledger.db"), key, os.environ.get("AAB_LEDGER_SYNC", "FULL"))
    siem = emitter_from_env()
    if siem is not None:
        ledger.add_listener(siem)
    broker = CredentialBroker(backend_from_env())
    plane = ControlPlane(Path(os.environ["AAB_POLICY"]), ledger, key, broker, hold_advisor=advisor_from_env())
    tokens_path = os.environ["AAB_TOKENS_FILE"]
    tokens = TokenStore.load(tokens_path)
    from .federation import federation_router  # Phase 3 endpoints

    return create_app(
        plane,
        tokens,
        extra_routers=(federation_router(plane),),
        admin_writes=os.environ.get("AAB_ADMIN_WRITES") == "1",
        console_dir=os.environ.get("AAB_CONSOLE_DIR") or None,
        console_idle_s=parse_idle_minutes(os.environ.get("AAB_CONSOLE_IDLE_MINUTES")),
        console_origins=parse_origins(os.environ.get("AAB_CONSOLE_ORIGINS")),
        tokens_path=tokens_path,
        console_base_path=parse_base_path(os.environ.get("AAB_CONSOLE_BASE_PATH")),
        console_credentials=parse_console_credentials(os.environ.get("AAB_CONSOLE_CREDENTIALS")),
    )
