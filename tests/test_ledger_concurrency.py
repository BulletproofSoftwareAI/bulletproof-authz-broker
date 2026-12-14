"""The ledger shares one SQLite connection across threads (the server runs sync
endpoints in a threadpool), so every read must serialize with ``append``'s
``BEGIN IMMEDIATE ... COMMIT``. Readers and writers hammer one Ledger here; any
exception, lost append or broken chain fails the test."""

import hashlib
import threading
from concurrent.futures import ThreadPoolExecutor
from decimal import Decimal

from fastapi.testclient import TestClient

from aab.auth import TokenEntry, TokenStore
from aab.crypto import SigningKey
from aab.ledger import Ledger, record_hash
from aab.server import create_app
from helpers import Agent, base_policy, make_plane

WRITERS = 4
APPENDS_PER_WRITER = 150
READERS = 12


def _body(w: int, i: int) -> dict:
    return {
        "principal": {"agent_class": f"class-{w % 2}", "agent_instance": f"inst-{w}"},
        "decision": "allow" if i % 3 else "deny",
        "pep": f"pep-{w}",
        "reason": "concurrency",
    }


def test_reads_concurrent_with_appends_never_fail(tmp_path):
    ledger = Ledger(tmp_path / "ledger.db", SigningKey.generate(), synchronous="NORMAL")
    errors: list[BaseException] = []
    appended: list[str] = []
    writers_done = threading.Event()
    start = threading.Barrier(WRITERS + READERS)

    def writer(w: int) -> None:
        try:
            start.wait()
            for i in range(APPENDS_PER_WRITER):
                kind = ("decision", "control", "observation")[i % 3]
                spend = [(f"class-{w % 2}", "USD", "2026-12-10", "2026-12", Decimal("0.01"))] if kind == "decision" else ()
                rec = ledger.append(kind, _body(w, i), spend=spend)
                appended.append(rec["decision_id"])
        except BaseException as exc:  # noqa: BLE001 - collected and asserted below
            errors.append(exc)

    def reader(r: int) -> None:
        try:
            start.wait()
            n = 0
            while not writers_done.is_set() or n < 3:
                n += 1
                seq, head = ledger.head
                recs = ledger.tail(max(0, seq - 5), 50)
                for rec in recs:
                    assert rec["seq"] > max(0, seq - 5)
                if recs:
                    assert ledger.get(recs[-1]["decision_id"]) == recs[-1]
                ledger.replay(agent_instance=f"inst-{r % WRITERS}", limit=50)
                ledger.replay(agent_class=f"class-{r % 2}", limit=50)
                for _ in ledger.iter_class(f"class-{r % 2}", batch=7):
                    pass
                for _ in ledger.iter_kind(("decision", "control", "observation")[r % 3]):
                    pass
                for _ in ledger.spend_rows():
                    pass
                ledger.decision_counts("2000-01-01")
                ledger.pep_counts("2000-01-01")
                ledger.get_escalation("esc_missing")
                ledger.list_escalations()
                if r % 4 == 0:
                    v = ledger.verify()
                    assert v["ok"], v
        except BaseException as exc:  # noqa: BLE001 - collected and asserted below
            errors.append(exc)

    threads = [threading.Thread(target=writer, args=(w,)) for w in range(WRITERS)]
    threads += [threading.Thread(target=reader, args=(r,)) for r in range(READERS)]
    for t in threads:
        t.start()
    for t in threads[:WRITERS]:
        t.join(60)
    writers_done.set()
    for t in threads[WRITERS:]:
        t.join(60)
    assert not any(t.is_alive() for t in threads), "a thread hung (deadlock?)"

    assert not errors, f"{len(errors)} errors; first: {errors[0]!r}"
    assert len(appended) == WRITERS * APPENDS_PER_WRITER
    for rid in appended:
        assert ledger.get(rid) is not None, rid
    v = ledger.verify()
    assert v["ok"] and v["count"] == WRITERS * APPENDS_PER_WRITER, v
    seq, head = ledger.head
    assert seq == WRITERS * APPENDS_PER_WRITER
    assert record_hash(ledger.tail(seq - 1, 1)[0]) == head
    assert sum(1 for _ in ledger.spend_rows()) == sum(
        1 for w in range(WRITERS) for i in range(APPENDS_PER_WRITER) if i % 3 == 0
    )
    ledger.close()


def test_generator_consumer_may_call_back_into_ledger(tmp_path):
    """Reads must not hold the lock across ``yield``: a consumer that reads or
    appends mid-iteration (from this or another thread) must not deadlock."""
    ledger = Ledger(tmp_path / "ledger.db", SigningKey.generate())
    for i in range(5):
        ledger.append("control", _body(0, i))
        ledger.append("decision", _body(0, i), spend=[("class-0", "USD", "2026-12-10", "2026-12", Decimal("1"))])

    def other_thread_append() -> None:
        t = threading.Thread(target=ledger.append, args=("observation", _body(1, 0)))
        t.start()
        t.join(5)
        assert not t.is_alive(), "append blocked by a suspended reader"

    for gen in (ledger.iter_kind("control"), ledger.iter_class("class-0", batch=2), ledger.iter_all(batch=2), ledger.spend_rows()):
        next(gen)
        other_thread_append()
        assert ledger.tail(0, 1)
        gen.close()
    assert ledger.verify()["ok"]
    ledger.close()


def test_console_reads_in_parallel_with_decisions(tmp_path):
    """The operator console's polling (feed, stats, peps, freezes, replay,
    verify, export) runs alongside PEP decisions without a single 500."""
    a = Agent("research", "research-1")
    plane = make_plane(tmp_path, base_policy(a))
    tokens = {"pep": ("gateway", ["pep"]), "op": ("oncall", ["operator"])}
    store = TokenStore([TokenEntry(n, hashlib.sha256(t.encode()).digest(), frozenset(r)) for t, (n, r) in tokens.items()])
    # No export spacing here: this test is about concurrency, not the per-token export limit.
    client = TestClient(create_app(plane, store, export_min_interval_s=0), raise_server_exceptions=False)
    pep, op = {"Authorization": "Bearer pep"}, {"Authorization": "Bearer op"}
    decisions = 120
    reads = [
        "/v1/feed?after_seq=0&limit=200",
        "/v1/stats",
        "/v1/peps",
        "/v1/freezes",
        "/v1/replay?agent_class=research",
        "/v1/ledger/verify",
        "/v1/ledger/export",
        "/health",
    ]

    def decide(i: int) -> int:
        body = a.request(resource=f"orders/{i}").model_dump(mode="json", exclude_none=True)
        return client.post("/v1/decide", json=body, headers=pep).status_code

    def read(i: int) -> int:
        return client.get(reads[i % len(reads)], headers=op).status_code

    with ThreadPoolExecutor(max_workers=16) as pool:
        futures = [pool.submit(decide, i) for i in range(decisions)]
        futures += [pool.submit(read, i) for i in range(decisions * 3)]
        codes = [f.result() for f in futures]

    assert codes.count(200) == len(codes), {c: codes.count(c) for c in set(codes)}
    v = plane.ledger.verify()
    exports = sum(1 for i in range(decisions * 3) if reads[i % len(reads)] == "/v1/ledger/export")
    # + the policy activation record, + one signed record per export (who took a copy of the ledger)
    assert v["ok"] and v["count"] == decisions + 1 + exports, v
