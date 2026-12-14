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
from .auth import ROLES, TokenStore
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


def normalize_origin(scheme: str, netloc: str) -> str:
    """``scheme://host[:port]`` lower-cased, with the scheme's default port dropped."""
    scheme, netloc = scheme.lower(), netloc.lower()
    default = _DEFAULT_PORTS.get(scheme)
    if default and netloc.endswith(default):
        netloc = netloc[: -len(default)]
    return f"{scheme}://{netloc}"


def cross_site_refusal(method: str, headers, allowed_origins: frozenset[str]) -> Optional[str]:
    """Why a state-changing request looks cross-site, or None to let it through.

    Defense in depth: the API takes its token from the Authorization header, which a cross-site
    form cannot set, so CSRF is already closed. This also refuses a write a browser marks as
    coming from another site (Sec-Fetch-Site), and, for browsers that do not send that header,
    one whose Origin is not this host. A request with neither header did not come from a web page
    (the aab CLI, an enforcement point, AgentXDR) and passes. ``allowed_origins`` are exact
    origins an operator configured (AAB_CONSOLE_ORIGINS), for a console embedded behind a proxy
    that rewrites Host; nothing in the request can add to them.
    """
    if method.upper() in _SAFE_METHODS:
        return None
    origin = headers.get("origin")
    parts = None
    if origin is not None:
        try:
            parts = urlsplit(origin)
        except ValueError:
            return f"{CROSS_SITE_REFUSED} (Origin)"
        if parts.scheme in ("http", "https") and parts.netloc and not parts.path and normalize_origin(parts.scheme, parts.netloc) in allowed_origins:
            return None
    site = headers.get("sec-fetch-site")
    if site is not None:
        return None if site in ("same-origin", "none") else f"{CROSS_SITE_REFUSED} (Sec-Fetch-Site: {site[:20]})"
    if origin is None:
        return None
    host = headers.get("host") or ""
    if (
        parts is not None
        and parts.scheme in ("http", "https")
        and parts.netloc
        and not parts.path
        and host
        and normalize_origin(parts.scheme, parts.netloc) == normalize_origin(parts.scheme, host)
    ):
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


class FreezeBody(_Body):
    agent_instance: Optional[str] = Field(None, max_length=200)
    agent_class: Optional[str] = Field(None, max_length=128)
    reason: str = Field("", max_length=500)

    _labels = field_validator("agent_instance", "agent_class")(_no_view_label)


class InstanceReleaseBody(_Body):
    agent_instance: str = Field(..., min_length=1, max_length=200)
    reason: str = Field("", max_length=500)
    owner: Optional[str] = Field(None, min_length=1, max_length=512)  # identity subject to hand the name to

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
    """FastAPI dependency: a bearer token holding one of ``allowed`` roles."""

    def dep(request: Request) -> PepCaller:
        header = request.headers.get("authorization", "")
        token = header[7:].strip() if header[:7].lower() == "bearer " else None
        entry = request.app.state.tokens.authenticate(token)
        if entry is None:
            raise HTTPException(401, "missing or invalid bearer token", headers={"WWW-Authenticate": "Bearer"})
        last_used = getattr(request.app.state, "token_last_used", None)
        if last_used is not None:
            last_used[entry.name] = now_iso()
        if not entry.roles & set(allowed):
            raise HTTPException(403, "token lacks the required role")
        return PepCaller(entry.name, entry.roles)

    return dep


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
) -> FastAPI:
    app = FastAPI(
        title="Agent Authorization Broker",
        version=__version__,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.plane = plane
    app.state.tokens = tokens
    app.state.token_last_used = {}
    app.state.admin_writes = admin_writes
    app.state.console_idle_s = console_idle_s
    app.state.console_origins = frozenset(console_origins)
    console_last: dict[tuple[str, str], tuple[float, str]] = {}
    console_last_lock = threading.Lock()

    def recent_console_record(name: str, kind: str, window_s: float) -> Optional[str]:
        """The id of this token's last ``kind`` record if it is under ``window_s`` old."""
        with console_last_lock:
            hit = console_last.get((name, kind))
        return hit[1] if hit and time.monotonic() - hit[0] < window_s else None

    def note_console_record(name: str, kind: str, record_id: str) -> None:
        with console_last_lock:
            console_last[(name, kind)] = (time.monotonic(), record_id)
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
        why = cross_site_refusal(request.method, request.headers, app.state.console_origins)
        if why is not None:
            return JSONResponse(status_code=403, content={"detail": why})
        return await call_next(request)

    @app.exception_handler(WritesDisabled)
    async def _writes_disabled(_req: Request, exc: WritesDisabled) -> JSONResponse:
        return JSONResponse(status_code=403, content={"detail": WRITES_DISABLED, "cli": exc.cli})

    @app.exception_handler(Exception)
    async def _internal(_req: Request, exc: Exception) -> JSONResponse:
        ref = reference_id()
        logger.error("internal error (reference %s): %s: %s", ref, type(exc).__name__, lg(exc, 2000))
        return JSONResponse(status_code=500, content={"detail": "internal error", "reference": ref})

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
    async def feed_stream(request: Request, after_seq: int = Query(0, ge=0), _c: PepCaller = Depends(role("auditor", "operator"))):
        async def gen():
            last = after_seq
            while not await request.is_disconnected():
                records = await run_in_threadpool(plane.ledger.tail, last, 200)
                for r in records:
                    last = r["seq"]
                    yield f"id: {last}\nevent: record\ndata: {json.dumps(r, separators=(',', ':'))}\n\n"
                if not records:
                    yield ": keep-alive\n\n"
                    await asyncio.sleep(0.5)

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
        try:
            return plane.freeze(
                actor=caller.name,
                agent_instance=body.agent_instance,
                agent_class=body.agent_class,
                reason=body.reason,
                unfreeze=unfreeze,
                responder=responder,
            )
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from None
        except PermissionError as exc:
            raise HTTPException(403, str(exc)) from None

    @app.post("/v1/instances/release")
    def release_instance(body: InstanceReleaseBody, caller: PepCaller = Depends(role("operator"))) -> dict:
        """Free an instance name taken by the wrong agent; its next verified use owns it."""
        try:
            return plane.release_instance(actor=caller.name, agent_instance=body.agent_instance, reason=body.reason, owner=body.owner)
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
    def console_signin(caller: PepCaller = Depends(role(*CONSOLE_ROLES))) -> dict:
        """The console's sign-in: who this token is, recorded as a signed control record."""
        if recent_console_record(caller.name, "signin", CONSOLE_RECORD_COALESCE_S) is None:
            rec = plane.record_console_event(actor=caller.name, roles=caller.roles, capability=CONSOLE_SIGNIN_CAP, verb="signin")
            note_console_record(caller.name, "signin", rec["decision_id"])
        return whoami(caller)

    @app.post("/v1/console/signout")
    def console_signout(body: SignoutBody = SignoutBody(), caller: PepCaller = Depends(role(*CONSOLE_ROLES))) -> dict:
        """The console's sign-out (by the person, or after the idle limit), recorded."""
        earlier = recent_console_record(caller.name, "signout", CONSOLE_RECORD_COALESCE_S)
        if earlier is not None:
            return {"recorded": earlier}
        rec = plane.record_console_event(
            actor=caller.name, roles=caller.roles, capability=CONSOLE_SIGNOUT_CAP, verb="signout", detail={"cause": body.cause}
        )
        note_console_record(caller.name, "signout", rec["decision_id"])
        return {"recorded": rec["decision_id"]}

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
        names = [e.name for e in tokens.entries if "pep" in e.roles]
        return views.peps_view(names, *plane.ledger.pep_counts(since))

    @app.get("/v1/tokens")
    def tokens_read(_c: PepCaller = Depends(role("operator"))) -> dict:
        return views.tokens_view(tokens.entries, app.state.token_last_used)

    @app.get("/v1/ledger/export")
    def ledger_export(caller: PepCaller = Depends(role("operator", "auditor"))) -> StreamingResponse:
        if export_min_interval_s > 0 and recent_console_record(caller.name, "export", export_min_interval_s) is not None:
            raise HTTPException(429, "one ledger export every few seconds per token; try again shortly")
        # Recorded before the first byte goes out, so the export lists its own record.
        rec = plane.record_console_event(actor=caller.name, roles=caller.roles, capability=LEDGER_EXPORT_CAP, verb="export")
        note_console_record(caller.name, "export", rec["decision_id"])
        def lines():
            for rec in plane.ledger.iter_all():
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

    def write_policy(mutate: Callable[[dict], dict], actor: str):
        """Edit the policy file and activate it; on any failure the old file and policy stay."""
        with policy_write_lock:
            path = plane.policy_path
            old_text = path.read_text(encoding="utf-8")
            doc = mutate(yaml.safe_load(old_text))  # may refuse (409) before anything is written
            try:
                dump_policy(doc, path)
                return plane.reload_policy(actor)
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

        p = write_policy(mutate, caller.name)
        return {"policy_version": p.version, "agent_class": body.agent_class, "mode": p.agents[body.agent_class].mode}

    # --- the console (static files, same origin) ------------------------------

    @app.get("/console", include_in_schema=False)
    def console_root_redirect() -> RedirectResponse:
        # A trailing slash makes the page's relative asset URLs resolve under /console/.
        return RedirectResponse("/console/", status_code=307, headers=CONSOLE_HEADERS)

    @app.get("/console/", include_in_schema=False)
    def console_index() -> Response:
        return console_file("index.html")

    @app.get("/console/{name}", include_in_schema=False)
    def console_file(name: str) -> Response:
        m = _CONSOLE_FILE.match(name)
        f = console_root / name
        if not m or not f.is_file():
            return JSONResponse({"detail": "not found"}, status_code=404, headers=CONSOLE_HEADERS)
        return Response(f.read_bytes(), media_type=_CONSOLE_TYPES[m.group(1)], headers=CONSOLE_HEADERS)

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
    tokens = TokenStore.load(os.environ["AAB_TOKENS_FILE"])
    from .federation import federation_router  # Phase 3 endpoints

    return create_app(
        plane,
        tokens,
        extra_routers=(federation_router(plane),),
        admin_writes=os.environ.get("AAB_ADMIN_WRITES") == "1",
        console_dir=os.environ.get("AAB_CONSOLE_DIR") or None,
        console_idle_s=parse_idle_minutes(os.environ.get("AAB_CONSOLE_IDLE_MINUTES")),
        console_origins=parse_origins(os.environ.get("AAB_CONSOLE_ORIGINS")),
    )
