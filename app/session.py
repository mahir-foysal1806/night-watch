import asyncio
import json
from typing import Any

from app.engine import EngineSession
from app.models import ApiError, MONEY_TYPES


class SessionWrapper:
    def __init__(self, session_id: str, config: dict):
        self.session_id = session_id
        self.engine = EngineSession(config)
        self.gap_timeout_s = config["gap_timeout_ms"] / 1000.0
        self.next_seq = 1
        self.processed: dict[int, tuple[str, int, dict]] = {}
        self.pending: dict[int, tuple[str, dict, asyncio.Future]] = {}
        self.gap_timer: asyncio.TimerHandle | None = None

    def _start_gap_timer(self) -> None:
        if self.gap_timer is not None:
            return
        loop = asyncio.get_running_loop()
        self.gap_timer = loop.call_later(self.gap_timeout_s, self._on_gap_timeout)

    def _cancel_gap_timer(self) -> None:
        if self.gap_timer is not None:
            self.gap_timer.cancel()
            self.gap_timer = None

    def _on_gap_timeout(self) -> None:
        self.gap_timer = None
        if not self.pending:
            return
        # Skip the missing seq we were waiting on.
        self.next_seq += 1
        self._drain_pending()
        if self.pending:
            self._start_gap_timer()

    def _drain_pending(self) -> None:
        while self.next_seq in self.pending:
            canon, data, fut = self.pending.pop(self.next_seq)
            status, body = self.engine.process(data)
            self.processed[self.next_seq] = (canon, status, body)
            if not fut.done():
                fut.set_result((status, body))
            self.next_seq += 1


class SessionManager:
    def __init__(self):
        self.sessions: dict[str, SessionWrapper] = {}

    async def handle_event(self, data: dict[str, Any]) -> tuple[int, dict]:
        session_id = data["session_id"]
        seq = data["seq"]
        ev_type = data["type"]
        canon = json.dumps(data, sort_keys=True, separators=(",", ":"))

        session = self.sessions.get(session_id)
        if session is None:
            if ev_type != "SESSION_START":
                raise ApiError(400, "UNKNOWN_SESSION")
            if seq != 1:
                raise ApiError(400, "INVALID_FIELD")
            session = SessionWrapper(session_id, data["config"])
            self.sessions[session_id] = session

        if ev_type in MONEY_TYPES:
            if data["account_id"] not in session.engine.accounts:
                raise ApiError(400, "UNKNOWN_ACCOUNT")
            if ev_type == "TRANSFER" and data["rail"] == "INTERNAL":
                if data["counterparty"]["account_id"] not in session.engine.accounts:
                    raise ApiError(400, "UNKNOWN_ACCOUNT")

        if seq in session.processed:
            old_canon, status, body = session.processed[seq]
            if old_canon != canon:
                raise ApiError(409, "PAYLOAD_MISMATCH")
            return status, body

        if seq in session.pending:
            old_canon, _, fut = session.pending[seq]
            if old_canon != canon:
                raise ApiError(409, "PAYLOAD_MISMATCH")
            return await asyncio.shield(fut)

        if seq < session.next_seq:
            raise ApiError(409, "STALE_SEQ")

        if seq == session.next_seq:
            session._cancel_gap_timer()
            status, body = session.engine.process(data)
            session.processed[seq] = (canon, status, body)
            session.next_seq += 1
            session._drain_pending()
            if session.pending:
                session._start_gap_timer()
            return status, body

        loop = asyncio.get_running_loop()
        fut = loop.create_future()
        session.pending[seq] = (canon, data, fut)
        session._start_gap_timer()
        return await asyncio.shield(fut)
