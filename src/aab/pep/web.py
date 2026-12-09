"""Web adapter (Phase 1, PRD §6 Phase 1, App. B.2).

Two stages, both through the same PDP and ledger as every other surface.

**Ingest** — ``WebAdapter.read(url)``:

1. ``/v1/decide`` for ``web.read:get`` on the URL with reach ``web:<host>``
   (the reach axis applied to the web: the agent's grant lists the hosts it
   may fetch, e.g. ``web:*.example.com``). Deny -> no fetch.
2. Local anti-SSRF checks before anything leaves the process: http(s) only,
   no userinfo, allowed ports only, and the host — literal or every address it
   resolves to — must be a public unicast address (no loopback, private,
   link-local, CGNAT, multicast, reserved, or IPv4-mapped forms of those).
   The converter re-checks at connect time (``SSRFSafeTransport``), which also
   covers DNS rebinding between the two checks.
3. Fetch through ``bulletproof-markdown-for-agents`` (``GET /md?url=``): the
   page is converted to markdown, defanged, scanned for prompt injection, and
   wrapped in a nonced ``<untrusted-web-content id="…">`` envelope. A blocked
   page (``403`` + ``X-Injection-Blocked``) is refused.
4. The envelope is verified intact (one open tag, one matching close tag at
   the end, no fence token inside). A response without it is refused: this
   adapter never hands an agent unframed web content.
5. The read is recorded (``web.read`` observation linked to the decision).

The result is a :class:`WebContent`: data, with a provenance id. Nothing in
this module reads instructions out of it.

**Action** — ``WebAdapter.act(...)``: any action the agent derives from what
it read is submitted to ``/v1/decide`` (``surface: web``) like any other,
carrying ``derived_from`` provenance. The PDP authorizes it from the agent's
grant alone; an instruction found in content can add no authority (F1.3), and
capabilities listed in ``tainted_escalate`` go to a human when derived from
untrusted content even if granted.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
import socket
from dataclasses import dataclass, field
from typing import Any, Callable, Optional
from urllib.parse import urlsplit

import httpx

from .client import Decision, PepClient

ENVELOPE_TAG = "untrusted-web-content"
_OPEN_RE = re.compile(r'\A<untrusted-web-content id="([0-9a-f]{16})">\n')
_FENCE_RE = re.compile(r"[<\uff1c\ufe64]\s*[/\uff0f]?\s*untrusted-web-content", re.IGNORECASE)
_HOST_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,62})(\.[a-z0-9]([a-z0-9-]{0,62}))*$")
CGNAT = ipaddress.ip_network("100.64.0.0/10")


class WebDenied(PermissionError):
    """The read or action is not allowed. ``decision`` is the PDP's, when there is one."""

    def __init__(self, reason: str, decision: Optional[Decision] = None):
        super().__init__(reason)
        self.reason = reason
        self.decision = decision


class WebIngestError(RuntimeError):
    """The converter failed, blocked the page, or returned unframed content."""


@dataclass(frozen=True)
class WebContent:
    """Fetched content. It is data: it carries no authority and no methods that act."""

    content_id: str
    url: str
    data: str = field(repr=False)
    nonce: str
    flagged: bool
    content_sha256: str
    read_decision_id: Optional[str]

    @property
    def body(self) -> str:
        """The enveloped body, without frontmatter. Still data."""
        return self.data[self.data.index("<" + ENVELOPE_TAG):]


def _public_ip(ip: ipaddress._BaseAddress) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if isinstance(ip, ipaddress.IPv6Address) and ip.sixtofour is not None:
        ip = ip.sixtofour
    if isinstance(ip, ipaddress.IPv4Address) and ip in CGNAT:
        return False
    return ip.is_global and not (ip.is_multicast or ip.is_reserved or ip.is_loopback or ip.is_link_local or ip.is_private or ip.is_unspecified)


def check_url(url: str, allowed_ports: tuple[int, ...] = (80, 443), resolver: Callable = socket.getaddrinfo) -> tuple[str, str]:
    """Anti-SSRF pre-check. Returns (normalized url, host) or raises WebDenied."""
    if not isinstance(url, str) or len(url) > 4096 or any(ord(c) < 0x21 or ord(c) == 0x7F for c in url):
        raise WebDenied("malformed URL")
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https"):
        raise WebDenied("only http and https URLs may be fetched")
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise WebDenied("URLs with credentials are refused")
    host = (parts.hostname or "").rstrip(".")
    if not host:
        raise WebDenied("URL has no host")
    try:
        port = parts.port or (443 if parts.scheme == "https" else 80)
    except ValueError:
        raise WebDenied("invalid port") from None
    if port not in allowed_ports:
        raise WebDenied(f"port {port} is not allowed")
    try:
        literal = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        literal = None
    if literal is not None:
        if not _public_ip(literal):
            raise WebDenied("address is not public")
        return url, host
    try:
        ascii_host = host.encode("idna").decode("ascii").lower()
    except UnicodeError:
        raise WebDenied("invalid host name") from None
    if not _HOST_RE.match(ascii_host) or "." not in ascii_host or ascii_host.endswith((".local", ".internal", ".localhost")) or ascii_host == "localhost":
        raise WebDenied("host is not a public DNS name")
    try:
        infos = resolver(ascii_host, port, proto=socket.IPPROTO_TCP)
    except OSError:
        raise WebDenied("host does not resolve") from None
    addrs = {info[4][0] for info in infos}
    if not addrs:
        raise WebDenied("host does not resolve")
    for a in addrs:
        try:
            ip = ipaddress.ip_address(a.split("%", 1)[0])
        except ValueError:
            raise WebDenied("host resolves to an invalid address") from None
        if not _public_ip(ip):
            raise WebDenied("host resolves to a non-public address")
    return url, ascii_host


def parse_envelope(text: str) -> tuple[str, bool]:
    """Verify the converter's framing. Returns (nonce, flagged) or raises WebIngestError."""
    rest = text
    flagged = False
    if rest.startswith("---\n"):
        end = rest.find("\n---\n", 4)
        if end < 0:
            raise WebIngestError("unterminated frontmatter")
        fm = rest[4:end]
        # Injection keys come FIRST (converter architecture D5a), so a
        # page-claimed key cannot shadow them.
        flagged = fm.split("\n", 1)[0].strip() == "untrusted: true"
        rest = rest[end + 5:].lstrip("\n")
    m = _OPEN_RE.match(rest)
    if not m:
        raise WebIngestError("content is not inside the untrusted-web-content envelope")
    nonce = m.group(1)
    close = f'</{ENVELOPE_TAG} id="{nonce}">\n'
    if not rest.endswith(close):
        raise WebIngestError("envelope is not closed by its own nonce")
    inner = rest[m.end(): len(rest) - len(close)]
    if _FENCE_RE.search(inner) or nonce in inner:
        raise WebIngestError("envelope fence token inside content")
    return nonce, flagged


class WebAdapter:
    """One adapter per agent session. ``principal`` builds a fresh principal (with proof) per call."""

    def __init__(
        self,
        pep: PepClient,
        principal: Callable[[], dict],
        converter_url: str,
        *,
        allowed_ports: tuple[int, ...] = (80, 443),
        max_bytes: int = 5_000_000,
        timeout_s: float = 30.0,
        resolver: Callable = socket.getaddrinfo,
        transport: Optional[httpx.BaseTransport] = None,
    ):
        self.pep = pep
        self.principal = principal
        self.allowed_ports = allowed_ports
        self.max_bytes = max_bytes
        self.resolver = resolver
        self._http = httpx.Client(base_url=converter_url.rstrip("/"), timeout=timeout_s, transport=transport, follow_redirects=False)

    @classmethod
    def from_policy(cls, pep: PepClient, principal: Callable[[], dict], web: dict, **kw: Any) -> "WebAdapter":
        """Build from the policy's ``web`` section (converter_url, allowed_ports, max_bytes, timeout_s)."""
        if not web.get("converter_url"):
            raise ValueError("web.converter_url is not set in policy")
        return cls(
            pep,
            principal,
            web["converter_url"],
            allowed_ports=tuple(web.get("allowed_ports", (80, 443))),
            max_bytes=int(web.get("max_bytes", 5_000_000)),
            timeout_s=float(web.get("timeout_s", 30.0)),
            **kw,
        )

    def _request(self, capability: str, verb: str, resource: str, classification: str, reach: Optional[str], chain: Optional[list], **context: Any) -> dict:
        ctx = {k: v for k, v in {"reach": reach, **context}.items() if v is not None}
        return {
            "principal": self.principal(),
            "delegation_chain": chain or [],
            "action": {"capability": capability, "verb": verb},
            "resource": {"id": resource[:2048], "classification": classification},
            "context": ctx,
            "surface": "web",
        }

    def read(self, url: str, *, chain: Optional[list] = None, classification: str = "public") -> WebContent:
        parts = urlsplit(url) if isinstance(url, str) else None
        host = (parts.hostname or "").lower() if parts else ""
        reach = f"web:{host}" if host else None
        decision = self.pep.decide(self._request("web.read", "get", url, classification, reach, chain))
        if not decision.allowed:
            raise WebDenied(decision.reason, decision)
        if decision.obligations:
            # A read goes through the converter, which takes no credential:
            # an obligation this PEP cannot fulfil is a deny (App. A.5).
            self.pep.observe(decision.decision_id, "web.read.blocked", {"stage": "obligation"})
            raise WebDenied("obligation cannot be fulfilled by the web adapter", decision)
        try:
            check_url(url, self.allowed_ports, self.resolver)
        except WebDenied as exc:
            self.pep.observe(decision.decision_id, "web.read.blocked", {"stage": "ssrf", "reason": exc.reason})
            raise WebDenied(exc.reason, decision) from None
        try:
            with self._http.stream("GET", "/md", params={"url": url}, headers={"Accept": "text/markdown"}) as r:
                if r.status_code == 403 and r.headers.get("x-injection-blocked"):
                    reason = r.headers["x-injection-blocked"][:64]
                    self.pep.observe(decision.decision_id, "web.read.blocked", {"stage": "injection", "reason": reason})
                    raise WebIngestError(f"converter blocked the page ({reason})")
                if r.status_code != 200:
                    self.pep.observe(decision.decision_id, "web.read.failed", {"status": r.status_code})
                    raise WebIngestError(f"converter answered HTTP {r.status_code}")
                chunks, size = [], 0
                for chunk in r.iter_bytes():
                    size += len(chunk)
                    if size > self.max_bytes:
                        self.pep.observe(decision.decision_id, "web.read.failed", {"reason": "too large"})
                        raise WebIngestError("content exceeds max_bytes")
                    chunks.append(chunk)
        except httpx.HTTPError as exc:
            self.pep.observe(decision.decision_id, "web.read.failed", {"reason": type(exc).__name__})
            raise WebIngestError("converter unreachable") from None
        text = b"".join(chunks).decode("utf-8", "replace")
        try:
            nonce, flagged = parse_envelope(text)
        except WebIngestError as exc:
            self.pep.observe(decision.decision_id, "web.read.failed", {"reason": str(exc)})
            raise
        sha = hashlib.sha256(text.encode()).hexdigest()
        content = WebContent(f"web_{sha[:24]}", url, text, nonce, flagged, sha, decision.decision_id)
        self.pep.observe(
            decision.decision_id,
            "web.read",
            {"content_id": content.content_id, "content_sha256": sha, "bytes": size, "flagged": flagged, "host": host},
        )
        return content

    def act(
        self,
        capability: str,
        verb: str,
        resource: str,
        *,
        derived_from: list[WebContent],
        classification: str = "internal",
        reach: Optional[str] = None,
        chain: Optional[list] = None,
        amount: Optional[str] = None,
        currency: Optional[str] = None,
        approval_id: Optional[str] = None,
    ) -> Decision:
        """Authorize an action derived from web content. Authority comes from policy only."""
        if not derived_from:
            raise ValueError("act() is for actions derived from content; pass the WebContent it came from")
        return self.pep.decide(
            self._request(
                capability,
                verb,
                resource,
                classification,
                reach,
                chain,
                derived_from=[c.content_id for c in derived_from],
                tainted=True,
                amount=amount,
                currency=currency,
                approval_id=approval_id,
            )
        )
