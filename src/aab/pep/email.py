"""Email adapter (Phase 2, PRD §6 Phase 2, App. B.3).

The adapter sits behind the organization's MTA (which must add
``Authentication-Results`` with its own authserv-id and strip any incoming
header that claims that id, RFC 8601 §5) and in front of the receiving agent
and the people it works for.

**Inbound** — :meth:`EmailAdapter.receive` turns one message into exactly one of:

* an :class:`InboundIntent` — the message carries a typed intent
  (``application/vnd.aab.intent+jws``) signed by a counterparty agent's
  ``did:key``. The adapter checks the signature and that the signed ``msg``
  binding (from, to, Message-ID, optional body digest) matches this message,
  maps the intent to a request through the policy's intent schema, and asks
  the PDP. The PDP re-derives the action from the signed claims, checks the
  sender's grant on all four axes, and claims the intent's ``jti`` once
  (F2.1, F2.3, F2.5). Allow -> the receiving agent may act; escalate -> one
  human decision, pre-verified and pre-summarized; deny -> nothing happens.
* a :class:`TriageItem` — anything else (prose, unsigned, unauthenticated,
  tampered). Prose is never parsed into an action (F2.2). The item carries a
  defanged, enveloped excerpt, the sender's verification status and flags
  (money movement, credentials, urgency, display-name spoofing), and is never
  actionable: unauthenticated mail is quarantined; mail from an authenticated
  domain is routed to a queue. A person reading a triage item sees facts and a
  fenced excerpt, not an ask (F2.4).

**Outbound** — :meth:`EmailAdapter.compose` asks the PDP for
``email.send:send`` on ``mailto:<to>``; if allowed it builds a message whose
body is sealed by the sending agent's key (a signed JWS binding from, to,
Message-ID and the body digest, carrying a typed intent when given) with the
PDP's signed decision attached. Recipients can verify who sent it and that it
was authorized (F2.6). Delivery (SMTP) stays with the caller's MTA.

Every step is recorded in the ledger (decisions by the PDP; receipt, triage
and sending as observations linked to them), with digests rather than content.
"""

from __future__ import annotations

import base64
import hashlib
import html
import json
import re
import secrets
import time
import unicodedata
from dataclasses import dataclass, field
from email import message_from_bytes
from email import policy as email_policy
from email.message import EmailMessage
from email.utils import format_datetime, getaddresses, make_msgid
from datetime import datetime, timezone
from html.parser import HTMLParser
from typing import Any, Callable, Optional

from ..crypto import CryptoError, SigningKey, b64u_decode, jws_sign_eddsa, jws_verify, public_from_did_key
from ..mail import DECISION_MEDIA_TYPE, INTENT_MEDIA_TYPE, SEAL_MEDIA_TYPE, EmailSettings, IntentError, sender_domain
from .client import Decision, PepClient

ENVELOPE_TAG = "untrusted-email-content"
_INVISIBLE = re.compile("[­͏؜ᅟᅠ឴឵᠋-᠏​-‏‪-‮⁠-⁯ㅤ︀-️﻿ﾠ\U000e0000-\U000e0fff]")
_FENCE = re.compile(r"<(?=\s*/?\s*untrusted-email-content)", re.IGNORECASE)
_URL = re.compile(r"\b(https?|ftp)://([^\s/<>\"']+)", re.IGNORECASE)
_ADDR_IN_NAME = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


# --- data the adapter hands out ------------------------------------------------


@dataclass(frozen=True)
class SenderAuth:
    verified: bool
    address: Optional[str]
    domain: Optional[str]
    method: Optional[str]  # "dmarc" | "dkim" | None
    detail: str


@dataclass(frozen=True)
class InboundIntent:
    decision: Decision
    intent_type: str
    params: dict
    sender: str
    sender_did: str
    message_id: Optional[str]

    @property
    def outcome(self) -> str:
        return self.decision.decision


@dataclass(frozen=True)
class TriageItem:
    """What a person may see about an untyped message. Never actionable."""

    message_sha256: str
    message_id: Optional[str]
    sender: Optional[str]
    sender_verified: bool
    auth_method: Optional[str]
    queue: Optional[str]
    disposition: str  # "quarantine" | "route"
    flags: tuple[str, ...]
    subject: str = field(repr=False)  # defanged + enveloped
    excerpt: str = field(repr=False)  # defanged + enveloped
    attachments: tuple[dict, ...] = ()
    actionable: bool = False
    guidance: str = ""


@dataclass(frozen=True)
class InboundResult:
    kind: str  # "intent" | "triage"
    intent: Optional[InboundIntent] = None
    triage: Optional[TriageItem] = None


class EmailDenied(PermissionError):
    def __init__(self, reason: str, decision: Optional[Decision] = None):
        super().__init__(reason)
        self.reason = reason
        self.decision = decision


# --- Authentication-Results (RFC 8601) ---------------------------------------------


def _strip_comments(value: str) -> str:
    out, depth, quoted, esc = [], 0, False, False
    for ch in value:
        if esc:
            if depth == 0:
                out.append(ch)
            esc = False
            continue
        if ch == "\\":
            esc = True
            if depth == 0:
                out.append(ch)
            continue
        if quoted:
            out.append(ch)
            if ch == '"':
                quoted = False
            continue
        if ch == "(":
            depth += 1
            continue
        if ch == ")" and depth:
            depth -= 1
            continue
        if depth:
            continue
        if ch == '"':
            quoted = True
        out.append(ch)
    return "".join(out)


def _split_semicolons(value: str) -> list[str]:
    parts, cur, quoted = [], [], False
    for ch in value:
        if ch == '"':
            quoted = not quoted
        if ch == ";" and not quoted:
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    parts.append("".join(cur))
    return [p.strip() for p in parts]


def parse_authentication_results(value: str) -> tuple[str, list[tuple[str, str, dict[str, str]]]]:
    """Returns (authserv_id, [(method, result, {ptype.property: value})])."""
    parts = _split_semicolons(_strip_comments(" ".join(str(value).split())))
    head = parts[0].split()
    authserv = head[0].lower() if head else ""
    results = []
    for p in parts[1:]:
        tokens = p.split()
        if not tokens or "=" not in tokens[0]:
            continue
        method, result = tokens[0].split("=", 1)
        props = {}
        for t in tokens[1:]:
            if "=" in t and "." in t.split("=", 1)[0]:
                k, v = t.split("=", 1)
                props[k.lower()] = v.strip('"').lower()
        results.append((method.split("/")[0].lower(), result.lower(), props))
    return authserv, results


def _aligned(d: str, from_domain: str) -> bool:
    # Relaxed alignment without a public-suffix list: the signing domain must
    # be the From domain or a parent of it with at least two labels.
    d = d.rstrip(".")
    return d.count(".") >= 1 and (from_domain == d or from_domain.endswith("." + d))


def authenticate_sender(msg, settings: EmailSettings) -> SenderAuth:
    froms = msg.get_all("From") or []
    addrs = getaddresses([str(f) for f in froms])
    if len(froms) != 1 or len(addrs) != 1 or not addrs[0][1]:
        return SenderAuth(False, None, None, None, "missing or multiple From addresses")
    address = addrs[0][1].lower()
    domain = sender_domain(address)
    if domain is None:
        return SenderAuth(False, address, None, None, "From address has no valid domain")
    trusted = set(a.lower() for a in settings.authserv_ids)
    if not trusted:
        return SenderAuth(False, address, domain, None, "no trusted authserv-id configured")
    for header in msg.get_all("Authentication-Results") or []:
        authserv, results = parse_authentication_results(str(header))
        if authserv not in trusted:
            continue  # someone else's verdict: ignore
        for method, result, props in results:
            if method == "dmarc" and result == "pass" and props.get("header.from", "").rstrip(".") == domain:
                return SenderAuth(True, address, domain, "dmarc", "dmarc=pass")
        for method, result, props in results:
            if method == "dkim" and result == "pass" and _aligned(props.get("header.d", ""), domain):
                return SenderAuth(True, address, domain, "dkim", "aligned dkim=pass")
        # Only the first header carrying our authserv-id counts (it is the one
        # our MTA added; it strips inbound copies per RFC 8601 §5).
        return SenderAuth(False, address, domain, None, "no aligned dmarc/dkim pass")
    return SenderAuth(False, address, domain, None, "no Authentication-Results from a trusted authserv-id")


# --- defanging ---------------------------------------------------------------------


class _Text(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.out: list[str] = []
        self._skip = 0

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style", "head", "title"):
            self._skip += 1
        elif tag in ("br", "p", "div", "li", "tr", "h1", "h2", "h3"):
            self.out.append("\n")

    def handle_endtag(self, tag):
        if tag in ("script", "style", "head", "title") and self._skip:
            self._skip -= 1

    def handle_data(self, data):
        if not self._skip:
            self.out.append(data)


def html_to_text(s: str) -> str:
    p = _Text()
    try:
        p.feed(s)
        p.close()
    except Exception:  # malformed HTML: fall back to escaping everything
        return html.escape(s)
    return "".join(p.out)


def defang(text: str, limit: int) -> str:
    """Make text inert for a model or a person: no hidden characters, no live links, no fence exits."""
    t = unicodedata.normalize("NFKC", text)
    t = _INVISIBLE.sub("", t)
    t = "".join(ch if ch in "\n\t" or unicodedata.category(ch)[0] != "C" else " " for ch in t)
    t = _URL.sub(lambda m: m.group(1).lower().replace("t", "x", 2) + "://" + m.group(2).replace(".", "[.]"), t)
    t = _FENCE.sub("&lt;", t)
    t = re.sub(r"[ \t]+", " ", t)
    t = re.sub(r"\n{3,}", "\n\n", t).strip()
    if len(t) > limit:
        t = t[:limit].rstrip() + " […]"
    return t


def envelope(text: str, nonce: Optional[str] = None) -> str:
    nonce = nonce or secrets.token_hex(8)
    return f'<{ENVELOPE_TAG} id="{nonce}">\n{text}\n</{ENVELOPE_TAG} id="{nonce}">'


def normalized_body(text: str) -> str:
    return "\n".join(line.rstrip() for line in text.replace("\r\n", "\n").replace("\r", "\n").split("\n")).strip("\n")


def body_sha256(text: str) -> str:
    return hashlib.sha256(normalized_body(text).encode("utf-8")).hexdigest()


def _flags(text: str, settings: EmailSettings) -> list[str]:
    low = unicodedata.normalize("NFKC", text).lower()
    flags = []
    for key, flag in (("money_terms", "money_movement"), ("credential_terms", "credential_request"), ("urgency_terms", "urgency")):
        if any(term in low for term in settings.triage[key]):
            flags.append(flag)
    return flags


# --- the adapter -----------------------------------------------------------------


class EmailAdapter:
    def __init__(self, pep: PepClient, settings: EmailSettings, mailboxes: tuple[str, ...], *, clock: Callable[[], float] = time.time):
        """``mailboxes``: the addresses this adapter receives for (signed intents must name one)."""
        self.pep = pep
        self.settings = settings
        self.mailboxes = frozenset(m.lower() for m in mailboxes)
        self.clock = clock

    # inbound -----------------------------------------------------------------

    def receive(self, raw: bytes) -> InboundResult:
        msg_sha = hashlib.sha256(raw).hexdigest()
        if len(raw) > self.settings.max_bytes:
            return self._triage(None, msg_sha, ["oversized"], "message exceeds max_bytes")
        msg = message_from_bytes(raw, policy=email_policy.default)
        intents = [p for p in msg.walk() if p.get_content_type() == INTENT_MEDIA_TYPE]
        if len(intents) > 1:
            return self._triage(msg, msg_sha, ["invalid_signed_intent"], "more than one intent part")
        if intents:
            try:
                return self._intent(msg, msg_sha, intents[0])
            except _Reject as exc:
                return self._triage(msg, msg_sha, ["invalid_signed_intent"], str(exc))
        seals = [p for p in msg.walk() if p.get_content_type() == SEAL_MEDIA_TYPE]
        flags: list[str] = []
        if len(seals) == 1:
            try:
                did, _, _ = self._verify_signed_part(msg, seals[0])
                flags.append("agent_sealed")
            except _Reject:
                flags.append("invalid_seal")
        elif seals:
            flags.append("invalid_seal")
        return self._triage(msg, msg_sha, flags, None)

    def _verify_signed_part(self, msg, part) -> tuple[str, dict, SenderAuth]:
        """Verify a signed part and its binding to this message. Returns (did, claims, auth)."""
        payload = part.get_payload(decode=True) or b""
        token = payload.decode("ascii", "replace").strip()
        try:
            body = json.loads(b64u_decode(token.split(".")[1]))
            did = body["iss"]
            header, claims = jws_verify(token, {"agent": public_from_did_key(did)})
        except (CryptoError, ValueError, KeyError, IndexError, TypeError) as exc:
            raise _Reject(f"signature: {type(exc).__name__}") from None
        if header.get("alg") != "EdDSA" or claims.get("sub") != did:
            raise _Reject("must be EdDSA-signed by its issuer")
        m = claims.get("msg")
        if not isinstance(m, dict):
            raise _Reject("no msg binding")
        auth = authenticate_sender(msg, self.settings)
        if not auth.address or str(m.get("from", "")).lower() != auth.address:
            raise _Reject("signed from differs from the From header")
        to = m.get("to")
        if not isinstance(to, list) or not self.mailboxes & {str(t).lower() for t in to}:
            raise _Reject("not addressed to this mailbox")
        mid = (msg.get("Message-ID") or "").strip()
        if not mid or m.get("message_id") != mid:
            raise _Reject("signed Message-ID differs from the message")
        if "body_sha256" in m:
            text = msg.get_body(preferencelist=("plain",))
            if text is None or m["body_sha256"] != body_sha256(text.get_content()):
                raise _Reject("message body was altered after signing")
        exp = claims.get("exp")
        if not isinstance(exp, int) or exp <= int(self.clock()):
            raise _Reject("signature expired")
        claims["_token"] = token
        return did, claims, auth

    def _intent(self, msg, msg_sha: str, part) -> InboundResult:
        did, claims, auth = self._verify_signed_part(msg, part)
        token = claims.pop("_token")
        mid = (msg.get("Message-ID") or "").strip()
        intent = claims.get("intent")
        if not isinstance(intent, dict) or not isinstance(intent.get("type"), str):
            raise _Reject("intent claim is missing")
        spec = self.settings.intents.get(intent["type"])
        if spec is None:
            raise _Reject("intent type is not declared in policy")
        try:
            action = spec.to_action(intent.get("params", {}), auth.address)
            params = spec.validate(intent.get("params", {}))
        except IntentError as exc:
            raise _Reject(f"intent schema: {exc}") from None
        req = {
            "principal": {
                "agent_class": claims.get("agent_class"),
                "agent_version": claims.get("agent_version"),
                "agent_instance": claims.get("agent_instance"),
                "identity": {"scheme": "did", "subject": did, "proof": token},
            },
            "delegation_chain": [],
            "action": {"capability": action["capability"], "verb": action["verb"]},
            "resource": {"id": action["resource"], "classification": action["classification"]},
            "context": {k: v for k, v in {"reach": action["reach"], "amount": action["amount"], "currency": action["currency"]}.items() if v is not None},
            "surface": "email",
        }
        try:
            decision = self.pep.decide(req)
        except ValueError as exc:  # request failed schema validation
            raise _Reject(f"intent claims invalid: {type(exc).__name__}") from None
        self.pep.observe(
            decision.decision_id,
            "email.intent",
            {"message_sha256": msg_sha, "intent_type": spec.type, "sender": auth.address, "sender_auth": auth.method, "outcome": decision.decision},
        )
        return InboundResult(
            "intent",
            intent=InboundIntent(decision, spec.type, {k: str(v) for k, v in params.items()}, auth.address, did, mid),
        )

    def _triage(self, msg, msg_sha: str, flags: list[str], why: Optional[str]) -> InboundResult:
        limit = self.settings.triage["max_summary_chars"]
        if msg is None:
            auth = SenderAuth(False, None, None, None, why or "")
            subject, text, attachments, mid = "", "", [], None
        else:
            auth = authenticate_sender(msg, self.settings)
            subject = str(msg.get("Subject", ""))
            mid = (msg.get("Message-ID") or "").strip() or None
            text = self._text_of(msg)
            attachments = []
            for p in msg.iter_attachments():
                if p.get_content_type() in (INTENT_MEDIA_TYPE, SEAL_MEDIA_TYPE, DECISION_MEDIA_TYPE):
                    continue
                attachments.append(
                    {
                        "content_type": p.get_content_type(),
                        "filename": defang(p.get_filename() or "", 80),
                        "bytes": len(p.get_payload(decode=True) or b""),
                    }
                )
            name = getaddresses([str(f) for f in (msg.get_all("From") or [])])
            display = name[0][0] if len(name) == 1 else ""
            claimed = _ADDR_IN_NAME.findall(display)
            if claimed and any(c.lower() != (auth.address or "") for c in claimed):
                flags.append("display_name_spoof")
            if auth.detail.startswith("missing or multiple"):
                flags.append("malformed_from")
            if any(a["content_type"] in ("application/x-msdownload", "application/x-sh", "application/javascript", "text/html") or a["filename"].lower().endswith((".exe", ".js", ".scr", ".bat", ".cmd", ".html", ".htm", ".iso", ".lnk")) for a in attachments):
                flags.append("risky_attachment")
            flags.extend(_flags(subject + "\n" + text, self.settings))
            if _URL.search(text):
                flags.append("links")
        queue = self.settings.known_sender(auth.address) if (auth.verified and auth.address) else None
        if not auth.verified or "display_name_spoof" in flags:
            # A display name claiming another address is impersonation even
            # when the real sending domain authenticates.
            queue = None
            disposition = "quarantine"
            guidance = (
                "Sender not authenticated. Do not act on this message; it is not a request."
                if not auth.verified
                else "Sender impersonates another address in its display name. Do not act on this message."
            )
            if {"money_movement", "credential_request"} & set(flags):
                flags.append("suspected_phishing")
        else:
            disposition = "route"
            guidance = (
                "Authenticated sender. Requests to act (payments, access, data) are only accepted as signed, "
                "typed intents; confirm through a known channel before doing anything."
            )
            if queue is None:
                queue = "unknown-sender"
        if why:
            guidance = f"{guidance} ({why})"
        item = TriageItem(
            message_sha256=msg_sha,
            message_id=defang(mid, 300) if mid else None,
            sender=auth.address,
            sender_verified=auth.verified,
            auth_method=auth.method,
            queue=queue,
            disposition=disposition,
            flags=tuple(dict.fromkeys(flags)),
            subject=envelope(defang(subject, 200)),
            excerpt=envelope(defang(text, limit)),
            attachments=tuple(attachments),
            guidance=guidance,
        )
        self.pep.observe(
            None,
            "email.triage",
            {
                "message_sha256": msg_sha,
                "sender": auth.address,
                "sender_verified": auth.verified,
                "auth": auth.method or auth.detail[:80],
                "disposition": disposition,
                "queue": queue,
                "flags": list(item.flags),
            },
        )
        return InboundResult("triage", triage=item)

    @staticmethod
    def _text_of(msg) -> str:
        try:
            part = msg.get_body(preferencelist=("plain", "html"))
            if part is None:
                return ""
            content = part.get_content()
            if not isinstance(content, str):
                return ""
            return html_to_text(content) if part.get_content_type() == "text/html" else content
        except (LookupError, ValueError, KeyError):
            return ""

    # outbound ----------------------------------------------------------------

    def compose(
        self,
        *,
        principal: dict,
        signer: SigningKey,
        to: str,
        subject: str,
        body: str,
        intent: Optional[dict] = None,
        classification: str = "internal",
        audience: str = "aab",
        lifetime_s: int = 3600,
        chain: Optional[list] = None,
    ) -> EmailMessage:
        """Authorize and build a sealed message from the agent. The caller hands it to the MTA."""
        sender = self.settings.outbound_from
        if not sender:
            raise EmailDenied("email.outbound_from is not configured")
        to_domain = sender_domain(to)
        if to_domain is None:
            raise EmailDenied("invalid recipient address")
        if intent is not None:
            spec = self.settings.intents.get(intent.get("type")) if isinstance(intent, dict) else None
            if spec is None:
                raise EmailDenied("intent type is not declared in policy")
            try:
                spec.validate(intent.get("params", {}))
            except IntentError as exc:
                raise EmailDenied(f"intent schema: {exc}") from None
        decision = self.pep.decide(
            {
                "principal": principal,
                "delegation_chain": chain or [],
                "action": {"capability": "email.send", "verb": "send"},
                "resource": {"id": f"mailto:{to.lower()}", "classification": classification},
                "context": {"reach": f"email:{to_domain}"},
                "surface": "email",
            }
        )
        if not decision.allowed:
            raise EmailDenied(decision.reason, decision)
        if decision.obligations:
            raise EmailDenied("obligation cannot be fulfilled by the email adapter", decision)
        mid = make_msgid(domain=sender_domain(sender))
        now = int(self.clock())
        claims: dict[str, Any] = {
            "iss": signer.did,
            "sub": signer.did,
            "aud": audience,
            "iat": now,
            "exp": now + lifetime_s,
            "jti": secrets.token_urlsafe(18),
            "agent_class": principal["agent_class"],
            "agent_version": principal["agent_version"],
            "agent_instance": principal["agent_instance"],
            "msg": {"from": sender.lower(), "to": [to.lower()], "message_id": mid, "body_sha256": body_sha256(body)},
            "aab_decision": decision.decision_id,
        }
        if intent is not None:
            claims["intent"] = {"type": intent["type"], "params": intent.get("params", {})}
        token = jws_sign_eddsa(signer, claims)
        m = EmailMessage(policy=email_policy.SMTP)
        m["From"] = sender
        m["To"] = to
        m["Subject"] = subject
        m["Date"] = format_datetime(datetime.fromtimestamp(now, timezone.utc))
        m["Message-ID"] = mid
        m["X-AAB-Decision"] = decision.decision_id
        m["X-AAB-Node"] = self.pep.node_id
        m["X-AAB-Agent"] = signer.did
        m.set_content(body)
        media = INTENT_MEDIA_TYPE if intent is not None else SEAL_MEDIA_TYPE
        m.add_attachment(token.encode("ascii"), maintype="application", subtype=media.split("/", 1)[1], filename="aab-intent.jws" if intent is not None else "aab-seal.jws")
        m.add_attachment(
            json.dumps(decision.raw, sort_keys=True).encode("utf-8"),
            maintype="application",
            subtype=DECISION_MEDIA_TYPE.split("/", 1)[1],
            filename="aab-decision.json",
        )
        self.pep.observe(
            decision.decision_id,
            "email.sent",
            {"message_id": mid, "to": to.lower(), "body_sha256": claims["msg"]["body_sha256"], "intent_type": (intent or {}).get("type"), "jti": claims["jti"]},
        )
        return m


class _Reject(Exception):
    pass
