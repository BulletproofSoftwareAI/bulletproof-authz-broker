"""Best-effort emission of ledger records to an existing SIEM (PRD §5.5).

Records are POSTed in the bulletproof-event-router wire shape (``category``,
``type``, ``source``, ``timestamp``, ``correlation_id``, ``payload``) from a
background thread with a bounded queue: the SIEM being slow or down never
delays or blocks a decision. The ledger, not the SIEM, is the record of
truth; a dropped SIEM event is counted and logged, and the record is still in
the signed ledger.
"""

from __future__ import annotations

import os
import queue
import threading
from typing import Optional

import httpx

from .logsafe import get_logger

logger = get_logger(__name__)


class SiemEmitter:
    def __init__(self, url: str, token: Optional[str] = None, max_queue: int = 10_000, timeout_s: float = 2.0):
        self.url = url
        self._headers = {"Authorization": f"Bearer {token}"} if token else {}
        self._q: "queue.Queue[dict]" = queue.Queue(max_queue)
        self.dropped = 0
        self._timeout = timeout_s
        self._thread = threading.Thread(target=self._run, name="aab-siem", daemon=True)
        self._thread.start()

    def __call__(self, record: dict) -> None:
        event = {
            "category": "authz",
            "type": f"{record.get('kind')}.{record.get('decision') or (record.get('action') or {}).get('verb', 'event')}",
            "source": "aab",
            "timestamp": record.get("ts"),
            "correlation_id": record.get("decision_id"),
            "payload": record,
        }
        try:
            self._q.put_nowait(event)
        except queue.Full:
            self.dropped += 1

    def _run(self) -> None:
        with httpx.Client(timeout=self._timeout) as client:
            while True:
                event = self._q.get()
                try:
                    r = client.post(self.url, json=event, headers=self._headers)
                    if not r.is_success:
                        self.dropped += 1
                        logger.warning("SIEM emission HTTP %d", r.status_code)
                except httpx.HTTPError as exc:
                    self.dropped += 1
                    logger.warning("SIEM emission failed: %s", type(exc).__name__)


def emitter_from_env() -> Optional[SiemEmitter]:
    url = os.environ.get("AAB_SIEM_URL")
    if not url:
        return None
    return SiemEmitter(url, os.environ.get("AAB_SIEM_TOKEN") or None)
