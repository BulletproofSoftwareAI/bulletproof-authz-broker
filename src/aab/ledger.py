"""Signed, hash-chained, append-only ledger (PRD §5.5, App. A.3, F0.5).

One record per decision, plus control records (freeze, unfreeze, approvals,
policy activation, mode changes, outages) and observation records (what a PEP
saw: a web read's ingest verdict, a credential redemption — never a secret).

Each record carries ``seq`` and ``prev_hash`` (``sha256:`` of the canonical
bytes of the previous full record, signature included) and is signed with the
node's Ed25519 key over its canonical form without ``signature``. Deleting,
reordering, inserting or editing any record breaks the chain at that point,
and :meth:`Ledger.verify` names the first broken ``seq``. SQLite triggers
refuse UPDATE and DELETE on the record table as a second line of defence; the
chain is what makes tampering *detectable* even by someone who bypasses them.

The verifier needs only the records and the public key: ``aab verify-ledger``
or :func:`verify_records` over an export.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator, Optional

from cryptography.hazmat.primitives.asymmetric import ed25519

from .attribution import (
    INSTANCE_UNATTRIBUTABLE_PARAMS,
    INSTANCE_UNATTRIBUTABLE_SQL,
    UNATTRIBUTABLE_PARAMS,
    UNATTRIBUTABLE_SQL,
    is_unverified_label,
    strip_label,
)
from .canonical import canonical_bytes, sha256_tagged, without
from .crypto import SigningKey, verify
from .ids import decision_id as new_decision_id
from .ids import new_id

GENESIS_HASH = "sha256:" + "0" * 64

_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS records (
    seq INTEGER PRIMARY KEY,
    record_id TEXT NOT NULL UNIQUE,
    ts TEXT NOT NULL,
    kind TEXT NOT NULL,
    agent_class TEXT,
    agent_instance TEXT,
    decision TEXT,
    body TEXT NOT NULL,
    hash TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS records_instance ON records(agent_instance, seq);
CREATE INDEX IF NOT EXISTS records_class ON records(agent_class, seq);
CREATE INDEX IF NOT EXISTS records_ts ON records(ts);
CREATE TRIGGER IF NOT EXISTS records_no_update BEFORE UPDATE ON records
    BEGIN SELECT RAISE(ABORT, 'ledger is append-only'); END;
CREATE TRIGGER IF NOT EXISTS records_no_delete BEFORE DELETE ON records
    BEGIN SELECT RAISE(ABORT, 'ledger is append-only'); END;
CREATE TABLE IF NOT EXISTS spend (
    record_id TEXT NOT NULL,
    subject_class TEXT NOT NULL,
    currency TEXT NOT NULL,
    day TEXT NOT NULL,
    month TEXT NOT NULL,
    amount TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS spend_subject ON spend(subject_class, currency);
CREATE TRIGGER IF NOT EXISTS spend_no_update BEFORE UPDATE ON spend
    BEGIN SELECT RAISE(ABORT, 'spend is append-only'); END;
CREATE TRIGGER IF NOT EXISTS spend_no_delete BEFORE DELETE ON spend
    BEGIN SELECT RAISE(ABORT, 'spend is append-only'); END;
CREATE TABLE IF NOT EXISTS escalations (
    escalation_id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    record_id TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    summary TEXT NOT NULL,
    status TEXT NOT NULL,
    decided_by TEXT,
    decided_at TEXT,
    used_by TEXT
);
CREATE TABLE IF NOT EXISTS instance_owners (
    agent_instance TEXT PRIMARY KEY,
    owner TEXT NOT NULL,
    scheme TEXT NOT NULL,
    agent_class TEXT NOT NULL,
    claimed_at TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS instance_owners_no_update BEFORE UPDATE ON instance_owners
    BEGIN SELECT RAISE(ABORT, 'instance owners are first-use only'); END;
CREATE TABLE IF NOT EXISTS nonces (
    scope TEXT NOT NULL,
    nonce TEXT NOT NULL,
    expires_at REAL NOT NULL,
    PRIMARY KEY (scope, nonce)
);
"""


def now_iso() -> str:
    t = datetime.now(timezone.utc)
    return t.strftime("%Y-%m-%dT%H:%M:%S.") + f"{t.microsecond // 1000:03d}Z"


def record_hash(record: dict) -> str:
    return sha256_tagged(canonical_bytes(record))


class LedgerError(RuntimeError):
    pass


class Ledger:
    """Thread-safe; one writer at a time (the chain is a total order).

    One SQLite connection is shared by every thread (the server runs sync
    endpoints in a threadpool), so every statement on it, reads included, runs
    under ``self._lock``. Iterators fetch bounded batches under the lock and
    yield outside it, so a slow or abandoned consumer never blocks writers.
    """

    def __init__(self, path: str | Path, key: SigningKey, synchronous: str = "FULL"):
        self.path = str(path)
        self.key = key
        self._lock = threading.RLock()
        if synchronous not in ("FULL", "NORMAL", "EXTRA"):
            raise LedgerError("synchronous must be FULL, NORMAL or EXTRA")
        self._db = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None)
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute(f"PRAGMA synchronous={synchronous}")
        self._db.executescript(_SCHEMA)
        signer = self._meta("signer_kid")
        if signer is None:
            self._set_meta("signer_kid", key.kid)
            self._set_meta("signer_public", key.public_b64u)
        elif signer != key.kid:
            # A ledger is verified against ONE key. Rotating it means starting
            # a new ledger (and recording the rotation in the old one).
            raise LedgerError(
                f"ledger at {self.path} was signed by key {signer}; the configured key is {key.kid}"
            )
        with self._lock:
            row = self._db.execute("SELECT seq, hash FROM records ORDER BY seq DESC LIMIT 1").fetchone()
        self._seq, self._head = (row[0], row[1]) if row else (0, GENESIS_HASH)
        self._listeners: list[Any] = []

    # --- meta -------------------------------------------------------------

    def _meta(self, key: str) -> Optional[str]:
        with self._lock:
            row = self._db.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        return row[0] if row else None

    def _set_meta(self, key: str, value: str) -> None:
        with self._lock:
            self._db.execute("INSERT OR REPLACE INTO meta(key, value) VALUES (?, ?)", (key, value))

    @property
    def head(self) -> tuple[int, str]:
        with self._lock:  # seq and hash from the same append, never one of each
            return self._seq, self._head

    # --- writing ----------------------------------------------------------

    def append(self, kind: str, body: dict, spend: Iterable[tuple[str, str, str, str, Decimal]] = ()) -> dict:
        """Append one record; returns the full signed record.

        ``body`` must not set ``seq``/``prev_hash``/``signature``/``signer``.
        ``spend`` rows ``(subject_class, currency, day, month, amount)`` are
        written in the same transaction, so a budget can never be consumed
        without its record (or the reverse).
        """
        if kind not in ("decision", "control", "observation"):
            raise LedgerError("unknown record kind")
        for reserved in ("seq", "prev_hash", "signature", "signer", "kind"):
            if reserved in body:
                raise LedgerError(f"record body may not set {reserved}")
        with self._lock:
            record = dict(body)
            record.setdefault("decision_id", new_decision_id() if kind == "decision" else new_id(kind[:3]))
            record.setdefault("ts", now_iso())
            record["kind"] = kind
            record["seq"] = self._seq + 1
            record["prev_hash"] = self._head
            record["signer"] = self.key.kid
            record["signature"] = self.key.sign(without(record, "signature"))
            h = record_hash(record)
            principal = record.get("principal") or {}
            try:
                self._db.execute("BEGIN IMMEDIATE")
                self._db.execute(
                    "INSERT INTO records(seq, record_id, ts, kind, agent_class, agent_instance, decision, body, hash)"
                    " VALUES (?,?,?,?,?,?,?,?,?)",
                    (
                        record["seq"],
                        record["decision_id"],
                        record["ts"],
                        kind,
                        principal.get("agent_class"),
                        principal.get("agent_instance"),
                        record.get("decision"),
                        canonical_bytes(record).decode("utf-8"),
                        h,
                    ),
                )
                for subject, currency, day, month, amount in spend:
                    self._db.execute(
                        "INSERT INTO spend(record_id, subject_class, currency, day, month, amount) VALUES (?,?,?,?,?,?)",
                        (record["decision_id"], subject, currency, day, month, str(amount)),
                    )
                self._db.execute("COMMIT")
            except BaseException:
                self._db.execute("ROLLBACK")
                raise
            self._seq, self._head = record["seq"], h
        for cb in list(self._listeners):
            try:
                cb(record)
            except Exception:  # noqa: BLE001 - a listener (SIEM, feed) never breaks a decision
                pass
        return record

    def add_listener(self, cb) -> None:
        self._listeners.append(cb)

    # --- reading ----------------------------------------------------------

    def _fetchall(self, sql: str, args: tuple = ()) -> list[tuple]:
        """Run one read to completion under the connection lock."""
        with self._lock:
            return self._db.execute(sql, args).fetchall()

    def _fetchone(self, sql: str, args: tuple = ()) -> Optional[tuple]:
        with self._lock:
            return self._db.execute(sql, args).fetchone()

    def get(self, record_id: str) -> Optional[dict]:
        row = self._fetchone("SELECT body FROM records WHERE record_id=?", (record_id,))
        return json.loads(row[0]) if row else None

    def tail(self, after_seq: int = 0, limit: int = 100) -> list[dict]:
        rows = self._fetchall(
            "SELECT body FROM records WHERE seq > ? ORDER BY seq LIMIT ?", (after_seq, max(1, min(limit, 1000)))
        )
        return [json.loads(r[0]) for r in rows]

    def replay(self, *, agent_instance: Optional[str] = None, agent_class: Optional[str] = None, limit: int = 1000) -> list[dict]:
        """Every record for a principal, in order (decisions and control records naming it).

        A decision whose caller's claim did not hold (aab.attribution) is not the
        named agent's: it is left out of that agent's replay and returned for
        ``unverified:<name>`` instead, with any observation filed under that label.
        """
        if agent_instance:
            column, name = "agent_instance", agent_instance
            sql, params = INSTANCE_UNATTRIBUTABLE_SQL, INSTANCE_UNATTRIBUTABLE_PARAMS
        elif agent_class:
            column, name = "agent_class", agent_class
            sql, params = UNATTRIBUTABLE_SQL, UNATTRIBUTABLE_PARAMS
        else:
            raise LedgerError("replay needs agent_instance or agent_class")
        if is_unverified_label(name):
            rows = self._fetchall(
                f"SELECT body FROM records WHERE ({column}=? AND {sql}) OR {column}=? ORDER BY seq LIMIT ?",
                (strip_label(name), *params, name, limit),
            )
        else:
            rows = self._fetchall(
                f"SELECT body FROM records WHERE {column}=? AND NOT {sql} ORDER BY seq LIMIT ?",
                (name, *params, limit),
            )
        return [json.loads(r[0]) for r in rows]

    def iter_all(self, batch: int = 1000) -> Iterator[dict]:
        last = 0
        while True:
            rows = self._fetchall("SELECT seq, body FROM records WHERE seq > ? ORDER BY seq LIMIT ?", (last, batch))
            if not rows:
                return
            for seq, body in rows:
                last = seq
                yield json.loads(body)

    def iter_kind(self, kind: str, batch: int = 1000) -> Iterator[dict]:
        """One kind's records, in order, read in batches (never all at once)."""
        last = 0
        while True:
            rows = self._fetchall(
                "SELECT seq, body FROM records WHERE kind=? AND seq > ? ORDER BY seq LIMIT ?", (kind, last, batch)
            )
            if not rows:
                return
            for seq, body in rows:
                last = seq
                yield json.loads(body)

    def iter_class(self, agent_class: str, kind: str = "decision", batch: int = 1000) -> Iterator[dict]:
        """One class's records of one kind, in order, read in batches (never all at once)."""
        last = 0
        while True:
            rows = self._fetchall(
                "SELECT seq, body FROM records WHERE agent_class=? AND kind=? AND seq > ? ORDER BY seq LIMIT ?",
                (agent_class, kind, last, batch),
            )
            if not rows:
                return
            for seq, body in rows:
                last = seq
                yield json.loads(body)

    def decision_counts(self, since: str) -> list[tuple]:
        """Decisions with ``ts >= since`` counted in SQL.

        Rows: ``(hour "YYYY-MM-DDTHH", decision, agent_class, failed_axis, reason, would_be,
        attributable, count)``; ``attributable`` is 0 when the caller's claim did not hold
        (aab.attribution), so the class is only what the caller named.
        """
        return self._fetchall(
            "SELECT substr(ts, 1, 13), decision, agent_class, json_extract(body, '$.failed_axis'),"
            " json_extract(body, '$.reason'), json_extract(body, '$.would_be'),"
            f" CASE WHEN {UNATTRIBUTABLE_SQL} THEN 0 ELSE 1 END, count(*)"
            " FROM records WHERE kind = 'decision' AND ts >= ? GROUP BY 1, 2, 3, 4, 5, 6, 7",
            (*UNATTRIBUTABLE_PARAMS, since),
        )

    def pep_counts(self, since: str) -> tuple[list[tuple], list[tuple]]:
        """Per PEP name since ``since``: ``[(pep, decisions, last ts)]`` and ``[(pep, outages)]``."""
        with self._lock:  # both counts from the same ledger state
            decisions = self._fetchall(
                "SELECT json_extract(body, '$.pep'), count(*), max(ts) FROM records"
                " WHERE kind = 'decision' AND ts >= ? GROUP BY 1",
                (since,),
            )
            outages = self._fetchall(
                "SELECT json_extract(body, '$.pep'), count(*) FROM records"
                " WHERE kind = 'control' AND ts >= ? AND json_extract(body, '$.action.capability') = 'aab.outage' GROUP BY 1",
                (since,),
            )
        return decisions, outages

    def spend_rows(self, batch: int = 1000) -> Iterator[tuple[str, str, str, str, str]]:
        """Every spend row in insertion order, read in batches (the table is append-only)."""
        last = 0
        while True:
            rows = self._fetchall(
                "SELECT rowid, subject_class, currency, day, month, amount FROM spend WHERE rowid > ? ORDER BY rowid LIMIT ?",
                (last, batch),
            )
            if not rows:
                return
            for row in rows:
                last = row[0]
                yield row[1:]

    def verify(self) -> dict:
        return verify_records(self.iter_all(), self.key.public)

    # --- escalations (mutable workflow state; every transition is also a ledger record)

    def put_escalation(self, row: dict) -> None:
        with self._lock:
            self._db.execute(
                "INSERT INTO escalations(escalation_id, created_at, expires_at, record_id, fingerprint, summary, status)"
                " VALUES (?,?,?,?,?,?, 'pending')",
                (row["escalation_id"], row["created_at"], row["expires_at"], row["record_id"], row["fingerprint"], json.dumps(row["summary"])),
            )

    def get_escalation(self, escalation_id: str) -> Optional[dict]:
        row = self._fetchone(
            "SELECT escalation_id, created_at, expires_at, record_id, fingerprint, summary, status, decided_by, decided_at, used_by"
            " FROM escalations WHERE escalation_id=?",
            (escalation_id,),
        )
        if not row:
            return None
        keys = ("escalation_id", "created_at", "expires_at", "record_id", "fingerprint", "summary", "status", "decided_by", "decided_at", "used_by")
        out = dict(zip(keys, row))
        out["summary"] = json.loads(out["summary"])
        return out

    def list_escalations(self, status: Optional[str] = "pending", limit: int = 100) -> list[dict]:
        q = "SELECT escalation_id FROM escalations"
        args: tuple = ()
        if status:
            q += " WHERE status=?"
            args = (status,)
        q += " ORDER BY created_at LIMIT ?"
        with self._lock:  # the ids and their rows from the same state
            ids = [r[0] for r in self._fetchall(q, args + (limit,))]
            return [e for e in (self.get_escalation(i) for i in ids) if e]

    def transition_escalation(self, escalation_id: str, from_status: str, to_status: str, *, actor: Optional[str] = None, used_by: Optional[str] = None) -> bool:
        """Compare-and-set; True if this call made the transition."""
        with self._lock:
            cur = self._db.execute(
                "UPDATE escalations SET status=?, decided_by=COALESCE(?, decided_by),"
                " decided_at=CASE WHEN ? IS NULL THEN decided_at ELSE ? END, used_by=COALESCE(?, used_by)"
                " WHERE escalation_id=? AND status=?",
                (to_status, actor, actor, now_iso(), used_by, escalation_id, from_status),
            )
            return cur.rowcount == 1

    # --- replay protection (email envelopes, federation reports) ----------

    def claim_nonce(self, scope: str, nonce: str, expires_at: float, now: float) -> bool:
        """Record ``nonce`` once; False if it was already seen and is unexpired."""
        with self._lock:
            self._db.execute("DELETE FROM nonces WHERE expires_at < ?", (now,))
            try:
                self._db.execute("INSERT INTO nonces(scope, nonce, expires_at) VALUES (?,?,?)", (scope, nonce, expires_at))
                return True
            except sqlite3.IntegrityError:
                return False

    # --- instance owners ---------------------------------------------------

    def claim_instance(
        self,
        agent_instance: str,
        owner: str,
        scheme: str,
        agent_class: str,
        *,
        stale: Optional[Callable[[str, str], bool]] = None,
        at: Optional[str] = None,
    ) -> str:
        """Bind ``agent_instance`` to ``owner`` on first use; return the owner on file.

        Atomic: of two first uses racing for one name, exactly one becomes the
        owner and both callers are told which. Rows are never updated in place.
        A name changes hands only when ``stale(scheme, owner)`` says its owner
        is no longer bound in policy (a rotated key), or through
        :meth:`release_instance`, which the engine calls only after writing a
        signed release record.
        """
        with self._lock:
            self._db.execute(
                "INSERT OR IGNORE INTO instance_owners(agent_instance, owner, scheme, agent_class, claimed_at) VALUES (?,?,?,?,?)",
                (agent_instance, owner, scheme, agent_class, at or now_iso()),
            )
            cur, cur_scheme = self._db.execute(
                "SELECT owner, scheme FROM instance_owners WHERE agent_instance=?", (agent_instance,)
            ).fetchone()
            if cur != owner and stale is not None and stale(cur_scheme, cur):
                self._db.execute("DELETE FROM instance_owners WHERE agent_instance=?", (agent_instance,))
                self._db.execute(
                    "INSERT INTO instance_owners(agent_instance, owner, scheme, agent_class, claimed_at) VALUES (?,?,?,?,?)",
                    (agent_instance, owner, scheme, agent_class, at or now_iso()),
                )
                cur = owner
        return cur

    def release_instance(self, agent_instance: str) -> None:
        with self._lock:
            self._db.execute("DELETE FROM instance_owners WHERE agent_instance=?", (agent_instance,))

    def instance_owners_backfilled(self) -> bool:
        return self._meta("instance_owners_backfilled") is not None

    def mark_instance_owners_backfilled(self) -> None:
        self._set_meta("instance_owners_backfilled", now_iso())

    def close(self) -> None:
        with self._lock:
            self._db.close()


def verify_records(records: Iterable[dict], public: ed25519.Ed25519PublicKey) -> dict:
    """Verify signature and chain of an ordered record stream.

    Returns ``{"ok": bool, "count": n, "head": hash, "first_bad_seq": seq|None, "reason": str|None}``.
    """
    prev = GENESIS_HASH
    expected_seq = 1
    count = 0
    for rec in records:
        seq = rec.get("seq")
        if seq != expected_seq:
            return {"ok": False, "count": count, "head": prev, "first_bad_seq": expected_seq, "reason": "sequence gap or reorder"}
        if rec.get("prev_hash") != prev:
            return {"ok": False, "count": count, "head": prev, "first_bad_seq": seq, "reason": "prev_hash does not match"}
        sig = rec.get("signature")
        if not isinstance(sig, str) or not verify(public, without(rec, "signature"), sig):
            return {"ok": False, "count": count, "head": prev, "first_bad_seq": seq, "reason": "bad signature"}
        prev = record_hash(rec)
        expected_seq += 1
        count += 1
    return {"ok": True, "count": count, "head": prev, "first_bad_seq": None, "reason": None}
