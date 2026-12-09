"""F0.12 hot-path latency: decision p99 within budget (PRD §7: < 50 ms local).

Measures the full decision — identity proof verification, delegation lookup,
evaluation, signing, and a durable (synchronous=FULL) ledger append — from
concurrent threads. CI hardware varies, so the budget is the PRD's 50 ms and
the test prints the measured percentiles; the benchmark command in
docs/OPERATIONS.md reproduces it on target hardware.
"""

import statistics
import time
from concurrent.futures import ThreadPoolExecutor

from aab.broker import CredentialBroker
from aab.crypto import SigningKey
from aab.engine import ControlPlane
from aab.ledger import Ledger
from helpers import PEP, Agent, base_policy

import yaml

BUDGET_MS = 50.0


def test_decision_p99_under_budget(tmp_path):
    agents = [Agent("research-agent") for _ in range(4)]
    doc = base_policy(*agents)
    (tmp_path / "p.yaml").write_text(yaml.safe_dump(doc))
    key = SigningKey.generate()
    plane = ControlPlane(tmp_path / "p.yaml", Ledger(tmp_path / "l.db", key, synchronous="FULL"), key, CredentialBroker(allow_dev=True))
    reqs = [agents[i % 4].request(resource=f"orders/{i}") for i in range(1200)]
    times: list[float] = []

    def one(req):
        t0 = time.perf_counter()
        r = plane.decide(req, PEP)
        times.append((time.perf_counter() - t0) * 1000)
        assert r["decision"] == "allow"

    for req in reqs[:50]:  # warm-up
        one(req)
    times.clear()
    with ThreadPoolExecutor(8) as pool:
        list(pool.map(one, reqs[50:]))
    times.sort()
    p50 = statistics.median(times)
    p99 = times[int(len(times) * 0.99) - 1]
    print(f"\ndecide latency over {len(times)} calls, 8 threads: p50={p50:.2f}ms p99={p99:.2f}ms")
    assert p99 < BUDGET_MS
    assert plane.ledger.verify()["ok"]
