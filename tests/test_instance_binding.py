"""agent_instance is bound to the identity that first used it (and the policy rule
that keeps one identity binding under one agent class).

The instance name is the agent's own claim: the proof only shows the caller chose
it. Before this, any key bound to a class could act under any instance name,
including one another key was using, so a freeze or a replay aimed at that name
could reach the wrong agent.
"""

import sqlite3
import threading

import pytest

from aab.engine import INSTANCE_OWNED_DETAIL, instance_owner
from aab.policy import PolicyError, parse_policy
from helpers import PEP, Agent, base_policy, make_plane

BINDING = "identity not bound to agent class"


def _detail(plane, response):
    """The denial detail lives in the signed ledger record, not the response."""
    return plane.ledger.get(response["decision_id"])["detail"]


def _two_keys_one_class():
    a1 = Agent("research-agent", instance="inst-x")
    a2 = Agent("research-agent", instance="inst-x")
    return a1, a2


def test_first_verified_use_owns_the_instance(tmp_path):
    a1, a2 = _two_keys_one_class()
    plane = make_plane(tmp_path, base_policy(a1, a2))
    assert plane.decide(a1.request(), PEP)["decision"] == "allow"
    r = plane.decide(a2.request(), PEP)
    assert (r["decision"], r["reason"], _detail(plane, r)) == ("deny", BINDING, INSTANCE_OWNED_DETAIL)
    # The owner keeps working; the other key works under a name of its own.
    assert plane.decide(a1.request(), PEP)["decision"] == "allow"
    a2.instance = "inst-y"
    assert plane.decide(a2.request(), PEP)["decision"] == "allow"


def test_instance_name_is_owned_across_classes(tmp_path):
    a = Agent("research-agent", instance="shared-name")
    b = Agent("writer-agent", instance="shared-name")
    plane = make_plane(tmp_path, base_policy(a, b))
    assert plane.decide(a.request(), PEP)["decision"] == "allow"
    r = plane.decide(b.request(), PEP)
    assert (r["decision"], _detail(plane, r)) == ("deny", INSTANCE_OWNED_DETAIL)


def test_instance_denial_stands_in_observe_mode(tmp_path):
    a1, a2 = _two_keys_one_class()
    plane = make_plane(tmp_path, base_policy(a1, a2, mode="observe"))
    plane.decide(a1.request(), PEP)
    r = plane.decide(a2.request(), PEP)
    assert (r["decision"], _detail(plane, r), r["would_be"]) == ("deny", INSTANCE_OWNED_DETAIL, None)


def test_a_failed_binding_claims_nothing(tmp_path):
    """Unbound, unenrolled and unpinned callers never claim a name."""
    owner = Agent("research-agent", instance="inst-z")
    stranger = Agent("research-agent", instance="inst-z")  # a key not in policy
    unenrolled = Agent("ghost-agent", instance="inst-z")
    plane = make_plane(tmp_path, base_policy(owner))
    assert plane.decide(stranger.request(), PEP)["reason"] == BINDING
    assert plane.decide(unenrolled.request(), PEP)["reason"] == BINDING
    assert plane.decide(owner.request(), PEP)["decision"] == "allow"


def test_an_unpinned_version_claims_nothing(tmp_path):
    from helpers import VERSION

    owner = Agent("research-agent", instance="inst-v")
    old_build = Agent("research-agent", instance="inst-v", version="sha256:" + "b" * 64)
    doc = base_policy(owner, old_build)
    doc["agents"]["research-agent"]["versions"] = [VERSION]
    plane = make_plane(tmp_path, doc)
    assert _detail(plane, plane.decide(old_build.request(), PEP)) == "agent version is not pinned in policy"
    assert plane.decide(owner.request(), PEP)["decision"] == "allow"


def test_frozen_owner_still_owns_its_name(tmp_path):
    a1, a2 = _two_keys_one_class()
    plane = make_plane(tmp_path, base_policy(a1, a2))
    plane.decide(a1.request(), PEP)
    plane.freeze(actor="oncall", agent_instance="inst-x", reason="contain")
    assert plane.decide(a1.request(), PEP)["reason"] == "frozen"
    # The second key cannot slip in under the frozen name, nor be blamed for it.
    assert _detail(plane, plane.decide(a2.request(), PEP)) == INSTANCE_OWNED_DETAIL


def test_ownership_survives_restart(tmp_path):
    a1, a2 = _two_keys_one_class()
    make_plane(tmp_path, base_policy(a1, a2)).decide(a1.request(), PEP)
    plane2 = make_plane(tmp_path, base_policy(a1, a2))
    assert _detail(plane2, plane2.decide(a2.request(), PEP)) == INSTANCE_OWNED_DETAIL
    assert plane2.decide(a1.request(), PEP)["decision"] == "allow"


def _forget_owners(db_path):
    """Make the ledger look like one written before instance owners existed."""
    db = sqlite3.connect(db_path)
    db.executescript(
        "DELETE FROM instance_owners;"
        " DELETE FROM meta WHERE key='instance_owners_backfilled';"
    )
    db.commit()
    db.close()


def test_upgrade_backfills_owners_from_the_ledger(tmp_path):
    a1, a2 = _two_keys_one_class()
    stranger = Agent("research-agent", instance="inst-s")  # unbound: claims nothing
    later = Agent("research-agent", instance="inst-s")
    plane = make_plane(tmp_path, base_policy(a1, a2, later))
    plane.decide(a1.request(), PEP)
    assert plane.decide(stranger.request(), PEP)["reason"] == BINDING
    plane.ledger.close()
    _forget_owners(tmp_path / "ledger.db")

    plane2 = make_plane(tmp_path, base_policy(a1, a2, later))
    assert plane2.ledger.instance_owners_backfilled()
    assert _detail(plane2, plane2.decide(a2.request(), PEP)) == INSTANCE_OWNED_DETAIL
    assert plane2.decide(a1.request(), PEP)["decision"] == "allow"
    # The stranger's denied attempt did not reserve inst-s.
    assert plane2.decide(later.request(), PEP)["decision"] == "allow"


def test_backfill_runs_once(tmp_path):
    a1, a2 = _two_keys_one_class()
    plane = make_plane(tmp_path, base_policy(a1, a2))
    plane.decide(a1.request(), PEP)
    plane.ledger.close()
    _forget_owners(tmp_path / "ledger.db")
    db = sqlite3.connect(tmp_path / "ledger.db")
    db.execute("INSERT INTO meta(key, value) VALUES ('instance_owners_backfilled', 'x')")
    db.commit()
    db.close()
    # Flag set, table empty: no second backfill, so the next first use wins.
    plane2 = make_plane(tmp_path, base_policy(a1, a2))
    assert plane2.decide(a2.request(), PEP)["decision"] == "allow"


def test_owner_rows_never_change_hands_in_place(tmp_path):
    a1, _ = _two_keys_one_class()
    plane = make_plane(tmp_path, base_policy(a1))
    plane.decide(a1.request(), PEP)
    with pytest.raises(sqlite3.IntegrityError):
        plane.ledger._db.execute("UPDATE instance_owners SET owner='did:x' WHERE agent_instance='inst-x'")


def test_operator_release_frees_a_name_and_survives_a_rebuild(tmp_path):
    a1, a2 = _two_keys_one_class()
    plane = make_plane(tmp_path, base_policy(a1, a2))
    plane.decide(a1.request(), PEP)
    rec = plane.release_instance(actor="oncall", agent_instance="inst-x", reason="taken by the wrong agent")
    assert rec["action"]["capability"] == "aab.instance.release" and rec["human_actor"] == "oncall"
    assert plane.decide(a2.request(), PEP)["decision"] == "allow"  # a new first use
    assert _detail(plane, plane.decide(a1.request(), PEP)) == INSTANCE_OWNED_DETAIL
    # A rebuilt owner table replays claims and releases in order: a2 still owns it.
    plane.ledger.close()
    _forget_owners(tmp_path / "ledger.db")
    plane2 = make_plane(tmp_path, base_policy(a1, a2))
    assert plane2.decide(a2.request(), PEP)["decision"] == "allow"
    assert _detail(plane2, plane2.decide(a1.request(), PEP)) == INSTANCE_OWNED_DETAIL


def test_squatter_denials_are_not_charged_to_the_owner(tmp_path):
    owner = Agent("research-agent", instance="victim")
    squatter = Agent("writer-agent", instance="victim")
    plane = make_plane(tmp_path, base_policy(owner, squatter))
    plane.decide(owner.request(), PEP)
    for _ in range(3):
        plane.decide(squatter.request(), PEP)
    own = plane.ledger.replay(agent_instance="victim")
    assert [r["decision"] for r in own] == ["allow"]
    filed = plane.ledger.replay(agent_instance="unverified:victim")
    assert len(filed) == 3 and all(r["principal"]["agent_class"] == "writer-agent" for r in filed)
    # The class claim held: the squatter's class sees its own probing.
    assert len([r for r in plane.ledger.replay(agent_class="writer-agent") if r["kind"] == "decision"]) == 3
    from aab.attribution import attributed_principal
    p = attributed_principal(filed[0])
    assert (p["agent_class"], p["agent_instance"]) == ("writer-agent", "unverified:victim")


def test_a_key_bound_by_name_cannot_act_as_another_class_by_card(tmp_path):
    from aab.cards import issue_card
    from aab.crypto import SigningKey
    from aab.models import DecideRequest
    from helpers import VERSION

    issuer = SigningKey.generate()
    k = Agent("b-agent", instance="nhi-k")
    grant = {"capabilities": {"db.read": ["get"]}, "ceiling": "internal", "reach": ["internal"]}
    doc = {"policy_version": "t", "identity": {"agent_card": {"issuers": [issuer.did]}},
           "agents": {"a-agent": {"mode": "enforce", "identities": [f"card-issuer:{issuer.did}"], "grant": grant},
                      "b-agent": {"mode": "enforce", "identities": [k.did], "grant": grant}}}
    plane = make_plane(tmp_path, doc)
    card = issue_card(issuer, agent_class="a-agent", agent_key=k.did, agent_version=VERSION)
    req = DecideRequest.model_validate({
        "principal": {"agent_class": "a-agent", "agent_version": VERSION, "agent_instance": "nhi-k",
                      "identity": {"scheme": "agent-card", "subject": k.did, "proof": k.proof(), "card": card}},
        "action": {"capability": "db.read", "verb": "get"},
        "resource": {"id": "r", "classification": "internal"}, "context": {"reach": "internal"}, "surface": "a2a"})
    r = plane.decide(req, PEP)
    assert (r["decision"], _detail(plane, r)) == ("deny", "verified identity is not bound to this agent class")
    assert plane.decide(k.request(), PEP)["decision"] == "allow"  # as its own class it works


def test_racing_first_uses_pick_exactly_one_owner(tmp_path):
    """Sixteen keys of one class race for one name through decide: one wins."""
    agents = [Agent("research-agent", instance="contested") for _ in range(16)]
    plane = make_plane(tmp_path, base_policy(*agents))
    got: list[str] = []
    start = threading.Barrier(len(agents))

    def go(a):
        start.wait()
        got.append(plane.decide(a.request(), PEP)["decision"])

    threads = [threading.Thread(target=go, args=(a,)) for a in agents]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sorted(got) == ["allow"] + ["deny"] * 15


def test_a_rotated_key_frees_its_names(tmp_path):
    old = Agent("billing-agent", instance="billing-1")
    new = Agent("billing-agent", instance="billing-1")
    make_plane(tmp_path, base_policy(old)).decide(old.request(), PEP)
    # The policy swaps the old key for the new one: the new key takes the name.
    plane = make_plane(tmp_path, base_policy(new))
    assert plane.decide(new.request(), PEP)["decision"] == "allow"
    # And the upgrade rebuild agrees, judged by the current policy.
    plane.ledger.close()
    _forget_owners(tmp_path / "ledger.db")
    stranger = Agent("billing-agent", instance="billing-1")
    plane2 = make_plane(tmp_path, base_policy(new, stranger))
    # The stranger asks first: the rebuild must already have handed the name to new.
    assert _detail(plane2, plane2.decide(stranger.request(), PEP)) == INSTANCE_OWNED_DETAIL
    assert plane2.decide(new.request(), PEP)["decision"] == "allow"


def test_a_still_bound_owner_keeps_its_name(tmp_path):
    a1, a2 = _two_keys_one_class()
    plane = make_plane(tmp_path, base_policy(a1, a2))
    plane.decide(a1.request(), PEP)
    assert _detail(plane, plane.decide(a2.request(), PEP)) == INSTANCE_OWNED_DETAIL


def test_release_can_hand_the_name_to_a_named_owner(tmp_path):
    a1, a2 = _two_keys_one_class()  # a1 squats a2's intended name
    plane = make_plane(tmp_path, base_policy(a1, a2))
    plane.decide(a1.request(), PEP)
    rec = plane.release_instance(actor="oncall", agent_instance="inst-x", owner=a2.did)
    assert rec["target"] == {"agent_instance": "inst-x", "owner": a2.did}
    assert _detail(plane, plane.decide(a1.request(), PEP)) == INSTANCE_OWNED_DETAIL  # cannot win it back
    plane.ledger.close()
    _forget_owners(tmp_path / "ledger.db")
    plane2 = make_plane(tmp_path, base_policy(a1, a2))
    assert _detail(plane2, plane2.decide(a1.request(), PEP)) == INSTANCE_OWNED_DETAIL
    assert plane2.decide(a2.request(), PEP)["decision"] == "allow"


def test_rebuilt_claims_keep_their_record_time(tmp_path):
    a1, _ = _two_keys_one_class()
    plane = make_plane(tmp_path, base_policy(a1))
    ts = plane.ledger.get(plane.decide(a1.request(), PEP)["decision_id"])["ts"]
    plane.ledger.close()
    _forget_owners(tmp_path / "ledger.db")
    plane2 = make_plane(tmp_path, base_policy(a1))
    row = plane2.ledger._db.execute("SELECT claimed_at, scheme FROM instance_owners WHERE agent_instance='inst-x'").fetchone()
    assert row == (ts, "did")


def test_names_may_not_start_with_the_view_label():
    from pydantic import ValidationError

    for field in ("agent_class", "agent_instance"):
        a = Agent("research-agent", instance="unverified:victim" if field == "agent_instance" else None)
        if field == "agent_class":
            a.agent_class = "unverified:research-agent"
        with pytest.raises(ValidationError):
            a.request()


# --- policy: one identity binding, one class ---------------------------------


def test_policy_refuses_one_binding_under_two_classes():
    a = Agent("research-agent")
    doc = base_policy(a)
    doc["agents"]["writer-agent"] = dict(doc["agents"]["research-agent"], identities=[a.did])
    with pytest.raises(PolicyError) as exc:
        parse_policy(doc)
    msg = str(exc.value)
    assert "agents.research-agent" in msg and "agents.writer-agent" in msg
    assert a.did not in msg  # names the classes, never the key


def test_policy_allows_one_card_issuer_under_many_classes():
    issuer = Agent("issuer")
    a = Agent("research-agent")
    doc = base_policy(a)
    doc["agents"]["research-agent"]["identities"] = [f"card-issuer:{issuer.did}"]
    doc["agents"]["writer-agent"] = dict(doc["agents"]["research-agent"])
    parse_policy(doc)


def test_reload_keeps_the_old_policy_when_a_binding_is_shared(tmp_path):
    import yaml

    a = Agent("research-agent")
    plane = make_plane(tmp_path, base_policy(a))
    doc = base_policy(a)
    doc["agents"]["writer-agent"] = dict(doc["agents"]["research-agent"], identities=[a.did])
    (tmp_path / "policy.yaml").write_text(yaml.safe_dump(doc, sort_keys=False))
    before = plane.policy.digest
    with pytest.raises(PolicyError):
        plane.reload_policy("oncall")
    assert plane.policy.digest == before and plane.policy.agent("writer-agent") is None
    with pytest.raises(PolicyError):
        make_plane(tmp_path, doc)  # nor does a node start on it
