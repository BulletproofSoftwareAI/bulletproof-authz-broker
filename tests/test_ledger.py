"""F0.5 signed ledger: the hash chain verifies, tampering is detected, records replay."""

import json
import sqlite3

import pytest

from aab.crypto import SigningKey
from aab.ledger import Ledger, LedgerError, verify_records
from helpers import PEP, Agent, base_policy, make_plane


@pytest.fixture
def populated(tmp_path):
    a = Agent("research-agent")
    plane = make_plane(tmp_path, base_policy(a))
    ids = [plane.decide(a.request(resource=f"orders/{i}"), PEP)["decision_id"] for i in range(5)]
    plane.freeze(actor="oncall", agent_instance=a.instance)
    plane.decide(a.request(), PEP)
    return plane, a, ids, tmp_path


def test_chain_verifies(populated):
    plane, *_ = populated
    v = plane.ledger.verify()
    assert v["ok"] and v["count"] == 8  # policy activation + 5 + freeze + 1


def test_record_shape_matches_contract(populated):
    plane, a, ids, _ = populated
    rec = plane.ledger.get(ids[0])
    for key in ("decision_id", "prev_hash", "ts", "principal", "delegation_chain", "surface", "action",
                "resource", "decision", "obligations", "policy_version", "mode", "human_actor", "signature"):
        assert key in rec, key
    assert rec["signature"].startswith("ed25519:")
    assert rec["prev_hash"].startswith("sha256:")


def test_update_and_delete_refused_by_database(populated):
    plane, *_ = populated
    with pytest.raises(sqlite3.DatabaseError):
        plane.ledger._db.execute("UPDATE records SET decision='deny' WHERE seq=2")
    with pytest.raises(sqlite3.DatabaseError):
        plane.ledger._db.execute("DELETE FROM records WHERE seq=2")


def _export(plane):
    return list(plane.ledger.iter_all())


def test_edit_detected(populated):
    plane, *_ = populated
    recs = _export(plane)
    recs[2]["decision"] = "deny"  # someone rewrote history in an export or with the triggers dropped
    v = verify_records(recs, plane.key.public)
    assert not v["ok"] and v["first_bad_seq"] == 3 and v["reason"] == "bad signature"


def test_resigned_edit_detected_by_chain(populated):
    """An attacker with the key who re-signs an edited record still breaks the next link."""
    plane, *_ = populated
    recs = _export(plane)
    from aab.canonical import without

    recs[2]["decision"] = "deny"
    recs[2]["signature"] = plane.key.sign(without(recs[2], "signature"))
    v = verify_records(recs, plane.key.public)
    assert not v["ok"] and v["first_bad_seq"] == 4 and v["reason"] == "prev_hash does not match"


def test_deletion_and_reorder_detected(populated):
    plane, *_ = populated
    recs = _export(plane)
    assert verify_records(recs[:3] + recs[4:], plane.key.public)["reason"] == "sequence gap or reorder"
    recs[3], recs[4] = recs[4], recs[3]
    assert not verify_records(recs, plane.key.public)["ok"]


def test_wrong_key_detected(populated):
    plane, *_ = populated
    v = verify_records(_export(plane), SigningKey.generate().public)
    assert not v["ok"] and v["reason"] == "bad signature"


def test_replay_by_principal(populated):
    plane, a, ids, _ = populated
    recs = plane.ledger.replay(agent_instance=a.instance)
    assert [r["decision_id"] for r in recs if r["kind"] == "decision"][:5] == ids
    assert any(r["kind"] == "control" and r["action"]["capability"] == "aab.freeze" for r in recs)
    assert recs[-1]["reason"] == "frozen"


def test_ledger_refuses_a_different_key(populated):
    plane, _, _, tmp_path = populated
    with pytest.raises(LedgerError):
        Ledger(tmp_path / "ledger.db", SigningKey.generate())


def test_survives_reopen(populated):
    plane, _, _, tmp_path = populated
    seq, head = plane.ledger.head
    reopened = Ledger(tmp_path / "ledger.db", plane.key)
    assert reopened.head == (seq, head)
    reopened.append("observation", {"detail": {"x": 1}})
    assert reopened.verify()["ok"]


def test_no_float_in_records(populated):
    plane, *_ = populated
    for r in _export(plane):
        assert "e+" not in json.dumps(r)
