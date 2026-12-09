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
from pathlib import Path
from typing import Any, Optional

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel, ConfigDict, Field
from starlette.concurrency import run_in_threadpool

from . import __version__
from .auth import TokenStore
from .broker import BrokerError, CredentialBroker, backend_from_env
from .crypto import SigningKey
from .engine import ControlPlane, PepCaller
from .ids import reference_id
from .ledger import Ledger
from .logsafe import get_logger, lg
from .models import DecideRequest
from .observe import propose_grant
from .peers import PortableDecisionError, verify_portable_decision
from .policy import PolicyError
from .siem import emitter_from_env

logger = get_logger(__name__)


class _Body(BaseModel):
    model_config = ConfigDict(extra="forbid")


class FreezeBody(_Body):
    agent_instance: Optional[str] = Field(None, max_length=200)
    agent_class: Optional[str] = Field(None, max_length=128)
    reason: str = Field("", max_length=500)


class RedeemBody(_Body):
    decision_id: str = Field(..., max_length=100)
    credential_id: str = Field(..., max_length=100)


class NoteBody(_Body):
    note: str = Field("", max_length=500)


class ObservationBody(_Body):
    decision_id: Optional[str] = Field(None, max_length=100)
    type: str = Field(..., min_length=1, max_length=64, pattern=r"^[a-z0-9_.-]+$")
    detail: dict = Field(default_factory=dict)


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
        if not entry.roles & set(allowed):
            raise HTTPException(403, "token lacks the required role")
        return PepCaller(entry.name, entry.roles)

    return dep


def create_app(plane: ControlPlane, tokens: TokenStore, extra_routers: tuple = ()) -> FastAPI:
    app = FastAPI(
        title="Agent Authorization Broker",
        version=__version__,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.plane = plane
    app.state.tokens = tokens

    @app.exception_handler(RequestValidationError)
    async def _validation(_req: Request, exc: RequestValidationError) -> JSONResponse:
        errors = [
            {"loc": [str(p) for p in e.get("loc", ())][:8], "type": e.get("type"), "msg": str(e.get("msg", ""))[:200]}
            for e in exc.errors()[:20]
        ]
        return JSONResponse(status_code=422, content={"detail": errors})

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

    @app.post("/v1/freeze")
    def freeze(body: FreezeBody, caller: PepCaller = Depends(role("operator"))) -> dict:
        try:
            return plane.freeze(actor=caller.name, agent_instance=body.agent_instance, agent_class=body.agent_class, reason=body.reason)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from None

    @app.post("/v1/unfreeze")
    def unfreeze(body: FreezeBody, caller: PepCaller = Depends(role("operator"))) -> dict:
        try:
            return plane.freeze(actor=caller.name, agent_instance=body.agent_instance, agent_class=body.agent_class, reason=body.reason, unfreeze=True)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from None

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
            p = plane.reload_policy(caller.name)
        except (PolicyError, ValueError) as exc:
            # The previous policy stays active; the operator gets the reason.
            raise HTTPException(422, f"policy rejected; previous policy still active: {exc}") from None
        return {"policy_version": p.version, "policy_digest": p.digest}

    @app.get("/v1/policy/propose")
    def propose(agent_class: str = Query(..., max_length=128), _c: PepCaller = Depends(role("operator"))) -> dict:
        if plane.policy.agent(agent_class) is None:
            raise HTTPException(404, "agent class is not enrolled")
        return propose_grant(plane.ledger.replay(agent_class=agent_class, limit=100000), agent_class, plane.policy)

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
    plane = ControlPlane(Path(os.environ["AAB_POLICY"]), ledger, key, broker)
    tokens = TokenStore.load(os.environ["AAB_TOKENS_FILE"])
    from .federation import federation_router  # Phase 3 endpoints

    return create_app(plane, tokens, extra_routers=(federation_router(plane),))
