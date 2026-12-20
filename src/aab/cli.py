"""``aab`` — the operator CLI (PRD §5.8, F0.11).

Local commands (files only)::

    aab init [DIR]                        node key + tokens + starter policy, in one step
    aab keygen OUT.pem                    a new Ed25519 node/issuer key
    aab token create NAME --roles pep [--expires 90d|2027-01-01T00:00:00Z]
                                          mint a token; prints it ONCE, stores its hash
    aab enroll CLASS --identity BINDING   add an agent class in observe mode
    aab card issue ...                    issue a signed agent card (operator as issuer)
    aab verify-ledger                     verify a ledger file against the node key
    aab export [--out FILE]               the ledger as JSON lines
    aab reconstruct ID --trail NODE=FILE  join several nodes' exports into one interaction
    aab serve                             run the PDP

Commands against a running PDP (``AAB_URL``, ``AAB_TOKEN``)::

    aab propose CLASS [--apply]           baseline from observed activity -> enforce
    aab freeze / unfreeze                 one-button kill switch (unfreeze asks for a step-up;
                                          --no-step-up for a responder-only token)
    aab token list / revoke NAME / reload API tokens on the running node (revoke asks for a step-up)
    aab replay --instance ID              an agent's full history
    aab feed [--follow]                   live activity
    aab escalations / approve ID / reject ID

Writes to the ledger always go through the PDP, never straight to the file:
the PDP holds the chain head, and a second writer would fork the chain.

Step-up: a person's destructive change (unfreeze, token revoke) asks, at the
terminal, for the caller's own token again and a reason of 8 to 500 characters,
and sends them as ``step_up``. Without a terminal it refuses rather than reuse
AAB_TOKEN, so a script holding a token cannot step up by itself. ``aab unfreeze
--no-step-up`` sends none, for a responder-only token, which the node lets lift a
responder's freeze without one; the node still refuses an operator token.
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import re
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Optional

import yaml

from .attribution import attributed_principal
from .auth import ROLES, AuthConfigError, TokenStore, format_utc, mint_token, parse_utc, token_name_problem
from .crypto import SigningKey
from .policy import PolicyError, dump_policy, load_policy

DEFAULT_URL = "http://127.0.0.1:8440"

STARTER_POLICY = """\
# Agent Authorization Broker policy: the single, versioned source of truth.
# Every agent class starts in observe mode: actions are recorded, nothing is
# blocked. Run `aab propose <class>` after real activity, review, and apply.
policy_version: "{version}"
classification_levels: [public, internal, confidential, restricted]
delegation:
  capabilities: [a2a.invoke]
  max_age_s: 3600
decisions:
  ttl_s: 60
identity:
  audience: aab
  proof_max_age_s: 300
agents: {{}}
"""


def _die(msg: str, code: int = 2) -> None:
    print(f"aab: {msg}", file=sys.stderr)
    raise SystemExit(code)


# --- local commands -----------------------------------------------------------

def cmd_keygen(args: argparse.Namespace) -> None:
    key = SigningKey.generate()
    try:
        key.save(args.out)
    except FileExistsError:
        _die(f"{args.out} exists; refusing to overwrite a key")
    print(json.dumps({"path": str(args.out), "did": key.did, "kid": key.kid}))


def _tokens_doc(path: Path) -> dict:
    if path.exists():
        doc = yaml.safe_load(path.read_text()) or {}
        doc.setdefault("tokens", [])
        return doc
    return {"tokens": []}


def cmd_token_create(args: argparse.Namespace) -> None:
    if not args.name or len(args.name) > 100:
        _die("the token name must be 1 to 100 characters")
    bad = token_name_problem(args.name)
    if bad:
        _die(f"the token name {bad} (it is part of the revoke URL and is recorded as the actor)")
    roles = [r.strip() for r in args.roles.split(",") if r.strip()]
    if not roles or not set(roles) <= ROLES:
        _die(f"roles must be a comma-separated subset of {sorted(ROLES)}")
    path = Path(args.tokens_file)
    doc = _tokens_doc(path)
    if any(t.get("name") == args.name for t in doc["tokens"]):
        _die(f"a token named {args.name!r} already exists")
    entry: dict[str, Any] = {"name": args.name, "roles": roles}
    expires = getattr(args, "expires", None)
    if expires:
        entry["expires_at"] = format_utc(_expiry(expires))
    token, h = mint_token()
    doc["tokens"].append({"name": args.name, "sha256": h, **entry})
    _write_private(path, yaml.safe_dump(doc, sort_keys=False))
    print(token)
    print(f"(shown once; only its hash is stored in {path})", file=sys.stderr)
    if entry.get("expires_at"):
        print(f"(expires {entry['expires_at']})", file=sys.stderr)
    print("load it on a running node with `aab token reload` (AAB_ADMIN_WRITES=1) or a restart", file=sys.stderr)


def _expiry(value: str) -> datetime:
    """--expires: a lifetime such as 90d or 12h, or an RFC 3339 UTC time; always in the future."""
    now = datetime.now(timezone.utc)
    m = re.fullmatch(r"(\d{1,5})([dh])", value.strip())
    if m:
        n = int(m.group(1))
        if n <= 0:
            _die("--expires must be in the future")
        at = now + (timedelta(days=n) if m.group(2) == "d" else timedelta(hours=n))
        return at.replace(microsecond=0)
    try:
        at = parse_utc(value, "--expires")
    except AuthConfigError as exc:
        _die(f"{exc}, or a lifetime such as 90d or 12h")
    if at <= now:
        _die("--expires must be in the future")
    return at


def _write_private(path: Path, text: str) -> None:
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(text)
    os.replace(tmp, path)


def cmd_init(args: argparse.Namespace) -> None:
    d = Path(args.dir)
    d.mkdir(parents=True, exist_ok=True)
    key_path, pol_path, tok_path = d / "node.pem", d / "policy.yaml", d / "tokens.yaml"
    for p in (key_path, pol_path, tok_path):
        if p.exists():
            _die(f"{p} exists; init only creates a fresh node")
    key = SigningKey.generate()
    key.save(key_path)
    from .observe import next_version

    pol_path.write_text(STARTER_POLICY.format(version=next_version("")))
    load_policy(pol_path)
    out: dict[str, Any] = {"node_id": key.did, "policy": str(pol_path), "key": str(key_path), "tokens_file": str(tok_path), "tokens": {}}
    doc = {"tokens": []}
    for name, roles in (("pep", ["pep"]), ("operator", ["operator", "auditor"]), ("approver", ["approver"])):
        token, h = mint_token()
        doc["tokens"].append({"name": name, "sha256": h, "roles": roles})
        out["tokens"][name] = token
    _write_private(tok_path, yaml.safe_dump(doc, sort_keys=False))
    out["next"] = [
        f"export AAB_SIGNING_KEY={key_path} AAB_POLICY={pol_path} AAB_TOKENS_FILE={tok_path} AAB_LEDGER_PATH={d / 'ledger.db'}",
        "aab enroll <agent-class> --identity <spiffe-id | did:key:… | card-issuer:did:key:…>",
        "aab serve",
    ]
    print(json.dumps(out, indent=2))
    print("(tokens are shown once; only their hashes are stored)", file=sys.stderr)


def cmd_enroll(args: argparse.Namespace) -> None:
    from .observe import EnrollError, enroll_agent

    path = Path(args.policy)
    try:
        doc = enroll_agent(yaml.safe_load(path.read_text()), args.agent_class, args.identity, args.description)
    except EnrollError as exc:
        _die(f"enroll refused: {exc}")
    try:
        dump_policy(doc, path)
    except PolicyError as exc:
        _die(f"enroll would produce an invalid policy: {exc}")
    print(json.dumps({"enrolled": args.agent_class, "mode": doc["agents"][args.agent_class]["mode"], "policy_version": doc["policy_version"]}))
    print("reload a running PDP with: aab reload", file=sys.stderr)


def cmd_card_issue(args: argparse.Namespace) -> None:
    from .cards import issue_card

    issuer = SigningKey.load(args.issuer_key)
    card = issue_card(
        issuer,
        agent_class=args.agent_class,
        agent_key=args.agent_key,
        agent_version=args.agent_version,
        capabilities=args.capability or [],
        endpoints=args.endpoint or [],
        lifetime=timedelta(days=args.days),
    )
    print(json.dumps(card, indent=2))


def cmd_verify_ledger(args: argparse.Namespace) -> None:
    from .ledger import Ledger

    key = SigningKey.load(args.key)
    ledger = Ledger(args.ledger, key)
    result = ledger.verify()
    print(json.dumps(result, indent=2))
    raise SystemExit(0 if result["ok"] else 1)


def cmd_export(args: argparse.Namespace) -> None:
    """Write the full ledger as JSON lines (for audit and cross-node reconstruction)."""
    from .ledger import Ledger

    key = SigningKey.load(args.key)
    ledger = Ledger(args.ledger, key)
    out = open(args.out, "w", encoding="utf-8") if args.out != "-" else sys.stdout
    try:
        n = 0
        for rec in ledger.iter_all():
            out.write(json.dumps(rec, sort_keys=True, separators=(",", ":")) + "\n")
            n += 1
    finally:
        if out is not sys.stdout:
            out.close()
    print(f"exported {n} records; node {key.did}", file=sys.stderr)


def cmd_reconstruct(args: argparse.Namespace) -> None:
    from .federation import FederationError, load_export, reconstruct

    trails = {}
    for spec in args.trail:
        node, sep, path = spec.partition("=")
        if not sep or not node.startswith("did:key:"):
            _die("each --trail is NODE_ID=path/to/export.jsonl")
        trails[node] = load_export(path)
    try:
        result = reconstruct(trails, args.decision_id)
    except FederationError as exc:
        _die(str(exc), 1)
    print(json.dumps(result, indent=2))
    raise SystemExit(0 if not result["missing"] else 3)


def cmd_serve(args: argparse.Namespace) -> None:
    import uvicorn

    for var in ("AAB_SIGNING_KEY", "AAB_POLICY", "AAB_TOKENS_FILE"):
        if not os.environ.get(var):
            _die(f"{var} is not set (see `aab init`)")
    check_tokens_file(os.environ["AAB_TOKENS_FILE"])
    from .server import parse_base_path, parse_console_credentials

    for var, parse in (("AAB_CONSOLE_BASE_PATH", parse_base_path), ("AAB_CONSOLE_CREDENTIALS", parse_console_credentials)):
        try:
            parse(os.environ.get(var))
        except ValueError as exc:
            _die(str(exc))
    uvicorn.run("aab.server:app_from_env", factory=True, host=args.host, port=args.port, workers=1, log_level="info")


def check_tokens_file(path: str) -> None:
    """Refuse to start, with one line naming the problem, on a tokens file the node would reject."""
    try:
        TokenStore.load(path)
    except AuthConfigError as exc:
        _die(f"AAB_TOKENS_FILE rejected: {exc}")
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        # Not the parser's message: it quotes the offending line, which may hold a hash.
        _die(f"AAB_TOKENS_FILE rejected: not valid YAML{f' (line {mark.line + 1})' if mark is not None else ''}")
    except (OSError, UnicodeDecodeError) as exc:
        _die(f"AAB_TOKENS_FILE rejected: cannot read it ({type(exc).__name__})")


# --- remote commands ----------------------------------------------------------

def _client():
    import httpx

    token = os.environ.get("AAB_TOKEN")
    if not token:
        _die("AAB_TOKEN is not set")
    return httpx.Client(base_url=os.environ.get("AAB_URL", DEFAULT_URL), headers={"Authorization": f"Bearer {token}"}, timeout=10)


def _call(method: str, path: str, **kw: Any) -> Any:
    with _client() as c:
        r = c.request(method, path, **kw)
    if r.status_code >= 400:
        _die(f"{method} {path}: HTTP {r.status_code}: {r.text[:500]}", 1)
    return r.json()


def cmd_reload(_args: argparse.Namespace) -> None:
    print(json.dumps(_call("POST", "/v1/policy/reload")))


def cmd_propose(args: argparse.Namespace) -> None:
    proposal = _call("GET", "/v1/policy/propose", params={"agent_class": args.agent_class})
    print(yaml.safe_dump(proposal, sort_keys=False))
    if not args.apply:
        print("review, then re-run with --apply to switch this class to enforce", file=sys.stderr)
        return
    from .observe import apply_proposal, proposal_digest

    path = Path(args.policy)
    doc = apply_proposal(yaml.safe_load(path.read_text()), args.agent_class, proposal["proposed_grant"])
    if proposal_digest(doc["agents"][args.agent_class]["grant"]) != proposal["proposal_digest"]:
        _die("the policy file differs from the one the PDP is running, so the result above is not what would be written; run aab reload and review again")
    dump_policy(doc, path)
    print(json.dumps(_call("POST", "/v1/policy/reload")))


def _target(args: argparse.Namespace) -> dict:
    if bool(args.instance) == bool(args.agent_class):
        _die("give exactly one of --instance or --class")
    return {"agent_instance": args.instance} if args.instance else {"agent_class": args.agent_class}


def cmd_freeze(args: argparse.Namespace) -> None:
    print(json.dumps(_call("POST", "/v1/freeze", json={**_target(args), "reason": args.reason}), indent=2))


def _interactive() -> bool:
    return sys.stdin.isatty()


def step_up_body(reason: str) -> dict:
    """``{"step_up": {...}}`` for a destructive change: the caller's token re-entered and a reason.

    Asked at the terminal (the token without echo); refused without one, so a script never
    steps up with the AAB_TOKEN it already holds. The server checks both on the request.
    """
    if not _interactive():
        _die("this change needs a step-up: run it at a terminal to re-enter your token and give a reason")
    reason = (reason or "").strip() or input("Reason (8 to 500 characters, recorded with your name): ").strip()
    if not 8 <= len(reason) <= 500:
        _die("the reason must be 8 to 500 characters")
    token = getpass.getpass("Re-enter your token to confirm: ").strip()
    if not token:
        _die("no token entered")
    return {"step_up": {"token": token, "reason": reason}}


def cmd_unfreeze(args: argparse.Namespace) -> None:
    if getattr(args, "no_step_up", False):
        # For a responder-only token (an automated responder lifting its own freeze); the node
        # still refuses an operator token without a step-up.
        body = {**_target(args), "reason": args.reason}
    else:
        body = {**_target(args), **step_up_body(args.reason)}
    print(json.dumps(_call("POST", "/v1/unfreeze", json=body), indent=2))


def cmd_token_list(_args: argparse.Namespace) -> None:
    print(json.dumps(_call("GET", "/v1/tokens"), indent=2))


def cmd_token_revoke(args: argparse.Namespace) -> None:
    from urllib.parse import quote

    print(json.dumps(_call("POST", f"/v1/tokens/{quote(args.name, safe='')}/revoke", json=step_up_body(args.reason)), indent=2))


def cmd_token_reload(args: argparse.Namespace) -> None:
    print(json.dumps(_call("POST", "/v1/tokens/reload", json={"reason": args.reason}), indent=2))


def cmd_replay(args: argparse.Namespace) -> None:
    t = _target(args)
    for rec in _call("GET", "/v1/replay", params=t)["records"]:
        print(_line(rec))


def _line(rec: dict) -> str:
    p = attributed_principal(rec)  # a claim that did not hold prints as unverified:<name>
    a = rec.get("action") or {}
    res = (rec.get("resource") or {}).get("id", "")
    verdict = rec.get("decision") or a.get("verb", "")
    extra = f" would_be={rec['would_be']}" if rec.get("would_be") else ""
    return f"{rec.get('seq'):>7} {rec.get('ts')} {rec.get('kind'):<11} {p.get('agent_class') or '-'}/{p.get('agent_instance') or '-'} {a.get('capability')}:{a.get('verb')} {res} -> {verdict} ({rec.get('reason') or ''}){extra}"


def cmd_feed(args: argparse.Namespace) -> None:
    after = args.after
    while True:
        page = _call("GET", "/v1/feed", params={"after_seq": after, "limit": 200})
        for rec in page["records"]:
            print(_line(rec), flush=True)
        after = page["next_after_seq"]
        if not args.follow:
            return
        if not page["records"]:
            time.sleep(1)


def cmd_escalations(_args: argparse.Namespace) -> None:
    print(json.dumps(_call("GET", "/v1/escalations"), indent=2))


def cmd_approve(args: argparse.Namespace) -> None:
    print(json.dumps(_call("POST", f"/v1/escalations/{args.escalation_id}/approve", json={"note": args.note}), indent=2))


def cmd_reject(args: argparse.Namespace) -> None:
    print(json.dumps(_call("POST", f"/v1/escalations/{args.escalation_id}/reject", json={"note": args.note}), indent=2))


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="aab", description="Agent Authorization Broker")
    sub = p.add_subparsers(dest="cmd", required=True)
    policy_default = os.environ.get("AAB_POLICY", "policy.yaml")

    s = sub.add_parser("init", help="create a node key, tokens and a starter policy")
    s.add_argument("dir", nargs="?", default=".")
    s.set_defaults(fn=cmd_init)

    s = sub.add_parser("keygen", help="generate an Ed25519 key")
    s.add_argument("out")
    s.set_defaults(fn=cmd_keygen)

    s = sub.add_parser("token", help="manage API tokens")
    ts = s.add_subparsers(dest="tcmd", required=True)
    t = ts.add_parser("create")
    t.add_argument("name")
    t.add_argument("--roles", required=True)
    t.add_argument("--tokens-file", default=os.environ.get("AAB_TOKENS_FILE", "tokens.yaml"))
    t.add_argument("--expires", help="a lifetime such as 90d or 12h, or an RFC 3339 UTC time (2027-01-01T00:00:00Z)")
    t.set_defaults(fn=cmd_token_create)
    t = ts.add_parser("list", help="tokens on the running node: roles, expiry, revoked, last used")
    t.set_defaults(fn=cmd_token_list)
    t = ts.add_parser("revoke", help="revoke a token on the running node now (asks for a step-up)")
    t.add_argument("name")
    t.add_argument("--reason", default="")
    t.set_defaults(fn=cmd_token_revoke)
    t = ts.add_parser("reload", help="re-read the tokens file on the running node (AAB_ADMIN_WRITES=1)")
    t.add_argument("--reason", default="")
    t.set_defaults(fn=cmd_token_reload)

    s = sub.add_parser("enroll", help="enroll an agent class (observe mode)")
    s.add_argument("agent_class")
    s.add_argument("--identity", action="append", required=True, help="spiffe://…, did:key:…, or card-issuer:did:key:…")
    s.add_argument("--description", default="")
    s.add_argument("--policy", default=policy_default)
    s.set_defaults(fn=cmd_enroll)

    s = sub.add_parser("card", help="agent cards")
    cs = s.add_subparsers(dest="ccmd", required=True)
    c = cs.add_parser("issue")
    c.add_argument("--issuer-key", required=True)
    c.add_argument("--agent-class", required=True)
    c.add_argument("--agent-key", required=True, help="the agent's did:key")
    c.add_argument("--agent-version")
    c.add_argument("--capability", action="append")
    c.add_argument("--endpoint", action="append")
    c.add_argument("--days", type=int, default=30)
    c.set_defaults(fn=cmd_card_issue)

    s = sub.add_parser("verify-ledger", help="verify the ledger's signatures and hash chain")
    s.add_argument("--ledger", default=os.environ.get("AAB_LEDGER_PATH", "aab-ledger.db"))
    s.add_argument("--key", default=os.environ.get("AAB_SIGNING_KEY", "node.pem"))
    s.set_defaults(fn=cmd_verify_ledger)

    s = sub.add_parser("export", help="export the ledger as JSON lines")
    s.add_argument("--ledger", default=os.environ.get("AAB_LEDGER_PATH", "aab-ledger.db"))
    s.add_argument("--key", default=os.environ.get("AAB_SIGNING_KEY", "node.pem"))
    s.add_argument("--out", default="-")
    s.set_defaults(fn=cmd_export)

    s = sub.add_parser("reconstruct", help="join ledger exports from several nodes into one interaction's trail")
    s.add_argument("decision_id")
    s.add_argument("--trail", action="append", required=True, help="NODE_ID=export.jsonl (repeat per node)")
    s.set_defaults(fn=cmd_reconstruct)

    s = sub.add_parser("serve", help="run the PDP")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8440)
    s.set_defaults(fn=cmd_serve)

    s = sub.add_parser("reload", help="reload the policy file on a running PDP")
    s.set_defaults(fn=cmd_reload)

    s = sub.add_parser("propose", help="propose a baseline grant from observed activity")
    s.add_argument("agent_class")
    s.add_argument("--apply", action="store_true")
    s.add_argument("--policy", default=policy_default)
    s.set_defaults(fn=cmd_propose)

    for name, fn in (("freeze", cmd_freeze), ("unfreeze", cmd_unfreeze), ("replay", cmd_replay)):
        s = sub.add_parser(name)
        s.add_argument("--instance")
        s.add_argument("--class", dest="agent_class")
        if name != "replay":
            s.add_argument("--reason", default="")
        if name == "unfreeze":
            s.add_argument(
                "--no-step-up",
                action="store_true",
                help="send no step-up: only for a responder-only AAB_TOKEN lifting a responder's freeze (the node refuses an operator token without one)",
            )
        s.set_defaults(fn=fn)

    s = sub.add_parser("feed", help="live activity feed")
    s.add_argument("--after", type=int, default=0)
    s.add_argument("--follow", "-f", action="store_true")
    s.set_defaults(fn=cmd_feed)

    s = sub.add_parser("escalations", help="list pending escalations")
    s.set_defaults(fn=cmd_escalations)
    for name, fn in (("approve", cmd_approve), ("reject", cmd_reject)):
        s = sub.add_parser(name)
        s.add_argument("escalation_id")
        s.add_argument("--note", default="")
        s.set_defaults(fn=fn)
    return p


def main(argv: Optional[list[str]] = None) -> None:
    args = build_parser().parse_args(argv)
    args.fn(args)


if __name__ == "__main__":
    main()
