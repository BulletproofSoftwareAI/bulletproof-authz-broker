"""A caller whose claim did not hold is never charged to the agent it named.

The ledger records the principal a caller *claimed*, plus whether its identity
proof verified (``principal.identity.verified``) and, for a verified identity,
whether it is bound to the class it named (reason ``identity not bound to agent
class``). Anyone can send an ``X-AAB-Principal`` header naming any agent, and a
``did:key`` costs nothing to make, so in either case the named class and
instance prove nothing. Replay, stats, the CLI, cross-node reconstruction,
observations and the console must file such a record under
``unverified:<name>``, never under the agent it names.

The principals come from the broker's own ``aab-principal-v1`` vectors
(``contracts/aab-principal-v1/vectors.json``, pinned below), decided end to end
with the clock at each vector's ``now``.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path

import pytest
import yaml

from aab import attribution, views
from aab.attribution import BINDING_REASON, UNBOUND_DETAILS, UNVERIFIED_PREFIX, attributable, attributed_principal
from aab.broker import CredentialBroker
from aab.cli import _line
from aab.crypto import SigningKey
from aab.engine import REASONS, ControlPlane
from aab.federation import reconstruct
from aab.ledger import Ledger
from aab.models import DecideRequest
from aab.pep.a2a import a2a_request, decode_header
from helpers import PEP, Agent

ROOT = Path(__file__).resolve().parent.parent
CONTRACT_DIR = ROOT / "contracts" / "aab-principal-v1"
PINNED_SHA256 = "64c246b61034fc7a4254ea56e4fab1efcfc90d5de459130f82109b5932819db2"
VECTORS = json.loads((CONTRACT_DIR / "vectors.json").read_text(encoding="utf-8"))
DECIDABLE = [v for v in VECTORS["vectors"] if v["principal"] is not None and v["expect"].get("error") != "malformed_header"]
VALID = next(v for v in VECTORS["vectors"] if v["id"] == "valid")
NAMED_CLASS = VALID["principal"]["agent_class"]
NAMED = VALID["principal"]["agent_instance"]


def _at(ts: int) -> datetime:
    return datetime.fromtimestamp(ts, timezone.utc)


class Clock:
    def __init__(self, ts: int):
        self.ts = ts

    def __call__(self) -> datetime:
        return _at(self.ts)


def _plane(tmp_path: Path, clock: Clock, versions: list | None = None) -> ControlPlane:
    """The vectors' agent class, bound to the vectors' agent key; it may invoke and delegate."""
    doc = {
        "policy_version": "attribution.1",
        "agents": {
            NAMED_CLASS: {
                "mode": "enforce",
                "identities": [VECTORS["test_keys"]["agent"]["did"]],
                "grant": {"capabilities": {"a2a.invoke": ["invoke"]}, "ceiling": "internal", "reach": ["internal"]},
                **({"versions": versions} if versions else {}),
            }
        },
    }
    pol = tmp_path / "policy.yaml"
    pol.write_text(yaml.safe_dump(doc, sort_keys=False))
    key = SigningKey.generate()
    return ControlPlane(pol, Ledger(tmp_path / "ledger.db", key, synchronous="NORMAL"), key, CredentialBroker(allow_dev=True), clock=clock)


def _decide(plane: ControlPlane, clock: Clock, vector: dict, chain: list | None = None) -> dict:
    clock.ts = vector["now"]
    body = a2a_request(decode_header(vector["header"]), vector["request"]["target_agent_id"])
    if chain:
        body["delegation_chain"] = chain
    plane.decide(DecideRequest.model_validate(body), PEP)
    return list(plane.ledger.iter_kind("decision"))[-1]


def _ids(records) -> set[str]:
    return {r["decision_id"] for r in records}


def test_vectors_are_the_pinned_contract():
    data = (CONTRACT_DIR / "vectors.json").read_bytes()
    assert hashlib.sha256(data).hexdigest() == PINNED_SHA256
    assert VECTORS["contract"] == "aab-principal-v1"


def test_labels_match_the_engine_reasons():
    assert attribution.IDENTITY_REASON == REASONS["identity"]
    assert attribution.BINDING_REASON == REASONS["binding"]


@pytest.mark.parametrize("vector", DECIDABLE, ids=lambda v: v["id"])
def test_a_decision_is_filed_under_the_named_agent_only_when_its_identity_verified(vector, tmp_path):
    clock = Clock(vector["now"])
    plane = _plane(tmp_path, clock)
    rec = _decide(plane, clock, vector)
    named, named_class = vector["principal"]["agent_instance"], vector["principal"]["agent_class"]
    assert rec["principal"]["agent_instance"] == named  # the ledger keeps the claim as evidence
    assert rec["principal"]["identity"]["verified"] is vector["expect"]["valid"]

    named_replay = _ids(plane.ledger.replay(agent_instance=named))
    class_replay = _ids(plane.ledger.replay(agent_class=named_class))
    labelled_replay = _ids(plane.ledger.replay(agent_instance=UNVERIFIED_PREFIX + named))
    now = datetime.now(timezone.utc)
    by_class = views.stats_view(plane.ledger.decision_counts(views.window_start(now, 1)), now, 1)["by_class"]
    shown = attributed_principal(rec)
    line = _line(rec)

    if vector["expect"]["valid"]:
        assert attributable(rec)
        assert rec["decision_id"] in named_replay and rec["decision_id"] in class_replay
        assert not labelled_replay
        assert set(by_class) == {named_class}
        assert shown["agent_instance"] == named and shown["agent_class"] == named_class
        assert f" {named_class}/{named} " in line
    else:
        assert not attributable(rec)
        assert not named_replay and not class_replay
        assert labelled_replay == {rec["decision_id"]}
        assert set(by_class) == {UNVERIFIED_PREFIX + named_class}
        assert shown["agent_instance"] == UNVERIFIED_PREFIX + named
        assert shown["agent_class"] == UNVERIFIED_PREFIX + named_class
        assert f" {UNVERIFIED_PREFIX}{named_class}/{UNVERIFIED_PREFIX}{named} " in line


def test_a_verified_did_key_not_bound_to_the_class_it_names_is_unverified(tmp_path):
    """A did:key costs nothing: proving one does not make its class or instance claim true."""
    clock = Clock(VALID["now"])
    plane = _plane(tmp_path, clock)
    real = _decide(plane, clock, VALID)
    attacker = Agent(NAMED_CLASS, NAMED, version=VALID["principal"]["agent_version"])
    req = DecideRequest.model_validate(a2a_request(attacker.principal(at=VALID["now"]), "vector-target"))
    plane.decide(req, PEP)
    forged = list(plane.ledger.iter_kind("decision"))[-1]
    assert forged["principal"]["identity"]["verified"] is True and forged["reason"] == BINDING_REASON

    assert _ids(plane.ledger.replay(agent_instance=NAMED)) == {real["decision_id"]}
    assert _ids(plane.ledger.replay(agent_class=NAMED_CLASS)) == {real["decision_id"]}
    assert _ids(plane.ledger.replay(agent_instance=UNVERIFIED_PREFIX + NAMED)) == {forged["decision_id"]}
    now = datetime.now(timezone.utc)
    by_class = views.stats_view(plane.ledger.decision_counts(views.window_start(now, 1)), now, 1)["by_class"]
    assert by_class == {NAMED_CLASS: {"allow": 1, "deny": 0, "escalate": 0},
                        UNVERIFIED_PREFIX + NAMED_CLASS: {"allow": 0, "deny": 1, "escalate": 0}}


def test_a_bound_identity_denied_only_for_its_version_stays_attributed(tmp_path):
    """Review finding: the binding reason also covers an unpinned version of a correctly bound key.
    That agent is who it says it is; its denial belongs in its own history."""
    clock = Clock(VALID["now"])
    plane = _plane(tmp_path, clock, versions=["sha256:" + "0" * 64])
    rec = _decide(plane, clock, VALID)
    assert rec["reason"] == BINDING_REASON and rec["detail"] == "agent version is not pinned in policy"
    assert rec["principal"]["identity"]["verified"] is True
    assert attributable(rec)
    assert _ids(plane.ledger.replay(agent_instance=NAMED)) == {rec["decision_id"]}
    assert not plane.ledger.replay(agent_instance=UNVERIFIED_PREFIX + NAMED)
    now = datetime.now(timezone.utc)
    assert set(views.stats_view(plane.ledger.decision_counts(views.window_start(now, 1)), now, 1)["by_class"]) == {NAMED_CLASS}
    assert f" {NAMED_CLASS}/{NAMED} " in _line(rec)


def test_sql_and_python_agree_on_records_missing_the_outcome_fields(tmp_path):
    """A decision without ``identity.verified`` or ``detail`` is attributed as written by both."""
    key = SigningKey.generate()
    ledger = Ledger(tmp_path / "l.db", key, synchronous="NORMAL")
    body = {"principal": {"agent_class": "c", "agent_instance": "i", "identity": {"scheme": "did"}}, "decision": "deny",
            "reason": BINDING_REASON}
    rec = ledger.append("decision", body)
    assert attributable(rec)
    assert _ids(ledger.replay(agent_instance="i")) == {rec["decision_id"]}
    assert not ledger.replay(agent_instance=UNVERIFIED_PREFIX + "i")


def test_an_observation_on_a_forged_decision_is_filed_under_the_label(tmp_path):
    forged_vector = next(v for v in VECTORS["vectors"] if v["id"] == "wrong-key")
    clock = Clock(forged_vector["now"])
    plane = _plane(tmp_path, clock)
    forged = _decide(plane, clock, forged_vector)
    obs = plane.record_observation(PEP, forged["decision_id"], "blocked", {})
    assert obs["principal"]["agent_instance"] == UNVERIFIED_PREFIX + NAMED
    assert obs["principal"]["agent_class"] == UNVERIFIED_PREFIX + NAMED_CLASS
    assert not plane.ledger.replay(agent_instance=NAMED)
    assert _ids(plane.ledger.replay(agent_instance=UNVERIFIED_PREFIX + NAMED)) == {forged["decision_id"], obs["decision_id"]}


def test_reconstruct_does_not_name_a_forged_child_as_the_agent(tmp_path):
    """A forged call can cite a real decision as its parent; the trail must not name it as the agent."""
    clock = Clock(VALID["now"])
    plane = _plane(tmp_path, clock)
    parent = _decide(plane, clock, VALID)
    forged_vector = next(v for v in VECTORS["vectors"] if v["id"] == "tampered-claims")
    child = _decide(plane, clock, forged_vector, chain=[{"decision_id": parent["decision_id"], "agent_instance": NAMED}])
    assert child["delegation_chain"] == [parent["decision_id"]] and child["principal"]["identity"]["verified"] is False
    trail = {plane.node_id: list(plane.ledger.iter_all())}
    steps = {s["decision_id"]: s for s in reconstruct(trail, parent["decision_id"])["steps"]}
    assert steps[parent["decision_id"]]["principal"] == {"agent_class": NAMED_CLASS, "agent_instance": NAMED}
    assert steps[child["decision_id"]]["principal"] == {"agent_class": UNVERIFIED_PREFIX + NAMED_CLASS,
                                                        "agent_instance": UNVERIFIED_PREFIX + NAMED}


def test_records_without_an_outcome_are_attributed_as_written():
    control = {"kind": "control", "principal": {"agent_class": "c", "agent_instance": "i"}}
    old = {"kind": "decision", "reason": "ok", "principal": {"agent_class": "c", "agent_instance": "i", "identity": {"scheme": "did"}}}
    assert attributed_principal(control)["agent_instance"] == "i"
    assert attributed_principal(old)["agent_instance"] == "i"
    already = {"kind": "decision", "principal": {"agent_instance": "unverified:i", "identity": {"verified": False}}}
    assert attributed_principal(already)["agent_instance"] == "unverified:i"


# --- the console applies the same rule -----------------------------------------------

CONSOLE_JS = ROOT / "src" / "aab" / "console" / "console.js"


def _console_rule() -> str:
    js = CONSOLE_JS.read_text(encoding="utf-8")
    start = js.index('const UNVERIFIED = "unverified:";')
    end = js.index("function outcomeChip(d)")
    return js[start:end]


def test_console_names_the_same_constants():
    rule = _console_rule()
    assert f'const UNVERIFIED = "{UNVERIFIED_PREFIX}";' in rule
    assert f'const BINDING_REASON = "{BINDING_REASON}";' in rule
    assert f"const UNBOUND_DETAILS = {json.dumps(list(UNBOUND_DETAILS), separators=(', ', ': '))};" in rule
    from aab.attribution import INSTANCE_OWNED_DETAIL

    assert f'const INSTANCE_OWNED_DETAIL = "{INSTANCE_OWNED_DETAIL}";' in rule


def test_engine_denies_unbound_identities_with_the_listed_details():
    src = (ROOT / "src" / "aab" / "engine.py").read_text(encoding="utf-8")
    for name in ("NOT_ENROLLED_DETAIL", "NOT_BOUND_DETAIL", "CARD_CLASS_DETAIL"):
        assert f'REASONS["binding"], hard=True, detail={name})' in src


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_console_shows_an_unverified_caller_under_the_label(tmp_path):
    forged = next(v for v in VECTORS["vectors"] if v["id"] == "wrong-key")
    cases = {
        "verified": {"kind": "decision", "reason": "ok", "principal": {**VALID["principal"], "identity": {"verified": True}}},
        "unverified": {"kind": "decision", "reason": REASONS["identity"], "principal": {**forged["principal"], "identity": {"verified": False}}},
        "unbound": {"kind": "decision", "reason": BINDING_REASON, "detail": UNBOUND_DETAILS[1], "principal": {**VALID["principal"], "identity": {"verified": True}}},
        "version": {"kind": "decision", "reason": BINDING_REASON, "detail": "agent version is not pinned in policy", "principal": {**VALID["principal"], "identity": {"verified": True}}},
        "control": {"kind": "control", "principal": {"agent_class": NAMED_CLASS, "agent_instance": NAMED}},
        "owned": {"kind": "decision", "reason": BINDING_REASON, "detail": "agent_instance is bound to another identity", "principal": {**VALID["principal"], "identity": {"verified": True}}},
    }
    script = tmp_path / "rule.js"
    script.write_text(_console_rule() + f"\nconst cases = {json.dumps(cases)};\n"
                      "const out = {};\nfor (const [k, d] of Object.entries(cases)) { const p = principal(d); out[k] = [p.agent_class, p.agent_instance, attributable(d)]; }\n"
                      "process.stdout.write(JSON.stringify(out));\n")
    got = json.loads(subprocess.run(["node", str(script)], check=True, capture_output=True, text=True).stdout)
    assert got["verified"] == [NAMED_CLASS, NAMED, True]
    assert got["unverified"] == [UNVERIFIED_PREFIX + NAMED_CLASS, UNVERIFIED_PREFIX + NAMED, False]
    assert got["unbound"] == [UNVERIFIED_PREFIX + NAMED_CLASS, UNVERIFIED_PREFIX + NAMED, False]
    assert got["version"] == [NAMED_CLASS, NAMED, True]
    assert got["control"] == [NAMED_CLASS, NAMED, True]
    assert got["owned"] == [NAMED_CLASS, UNVERIFIED_PREFIX + NAMED, True]  # the class held; the instance did not
