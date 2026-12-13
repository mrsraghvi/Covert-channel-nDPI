from __future__ import annotations

import asyncio
import unittest
from types import SimpleNamespace
from unittest.mock import patch
from uuid import uuid4

from app.database import Alert, Flow
from app.engine import ConnectionManager, IngestEngine, _sanitize_flow


class FakeSession:
    def __init__(self):
        self.added = []
        self.commit_count = 0
        self.flow_id = 0
        self.alert_id = 0

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_args):
        return False

    async def execute(self, _statement):
        return FakeResult()

    def add_all(self, rows):
        self.added.extend(rows)

    async def flush(self):
        for row in self.added:
            if isinstance(row, Flow) and row.id is None:
                self.flow_id += 1
                row.id = self.flow_id

    async def commit(self):
        self.commit_count += 1
        for row in self.added:
            if isinstance(row, Alert) and row.id is None:
                self.alert_id += 1
                row.id = self.alert_id


class FakeResult:
    def __init__(self, rows=(), scalar=0):
        self.rows = rows
        self.value = scalar

    def scalars(self):
        return self

    def all(self):
        return self.rows

    def scalar(self):
        return self.value


class FakeWebSocket:
    def __init__(self):
        self.messages = []

    async def send_json(self, message):
        self.messages.append(message)


class IngestBatchTests(unittest.IsolatedAsyncioTestCase):
    async def test_slow_websocket_client_does_not_block_batch_delivery(self):
        ws_manager = ConnectionManager()
        fast_client = FakeWebSocket()

        class SlowWebSocket:
            async def send_json(self, _message):
                await asyncio.Event().wait()

        slow_client = SlowWebSocket()
        ws_manager.active.update((fast_client, slow_client))

        with patch("app.engine.WS_SEND_TIMEOUT_S", 0.01):
            await ws_manager.broadcast_batch([{"type": "flow"}])

        self.assertEqual(len(fast_client.messages), 1)
        self.assertNotIn(slow_client, ws_manager.active)

    async def test_queue_applies_backpressure_when_full(self):
        engine = IngestEngine(ConnectionManager())
        engine._ingest_queue = asyncio.Queue(maxsize=1)
        first_batch_started = asyncio.Event()
        release_first_batch = asyncio.Event()
        processed = []

        async def hold_first_batch(batch):
            marker = batch[0].raw_flow["flow_id"]
            if marker == 1:
                first_batch_started.set()
                await release_first_batch.wait()
            processed.extend(item.raw_flow["flow_id"] for item in batch)

        engine._process_batch = hold_first_batch
        with patch("app.engine.AsyncSessionLocal", return_value=FakeSession()):
            try:
                await engine.enqueue({"flow_id": 1})
                await asyncio.wait_for(first_batch_started.wait(), timeout=1)
                await engine.enqueue({"flow_id": 2})

                third_enqueue = asyncio.create_task(engine.enqueue({"flow_id": 3}))
                await asyncio.sleep(0)
                self.assertFalse(third_enqueue.done())

                release_first_batch.set()
                await asyncio.wait_for(third_enqueue, timeout=1)
            finally:
                release_first_batch.set()
                await engine.stop()

        self.assertEqual(processed, [1, 2, 3])

    async def test_pending_database_rows_are_recovered_on_start(self):
        queued = SimpleNamespace(
            id=uuid4(),
            raw_flow={"flow_id": 41},
            enqueued_at=None,
        )

        class RecoverySession(FakeSession):
            async def execute(self, statement):
                if "count(" in str(statement).lower():
                    return FakeResult(scalar=1)
                return FakeResult(rows=[queued])

        engine = IngestEngine(ConnectionManager())

        async def idle_worker():
            await asyncio.Event().wait()

        engine._run_ingest_worker = idle_worker
        with patch("app.engine.AsyncSessionLocal", return_value=RecoverySession()):
            await engine.start()
            self.assertEqual(engine.durable_pending, 1)
            self.assertEqual(engine.ingest_queue_depth, 1)
            recovered = await engine._ingest_queue.get()
            self.assertEqual(recovered.queue_id, queued.id)
            self.assertEqual(recovered.raw_flow, queued.raw_flow)
            engine._ingest_queue.task_done()
            await engine.stop()

    async def test_ambiguous_commit_does_not_insert_flow_twice(self):
        engine = IngestEngine(ConnectionManager())
        ambiguous_session = None
        session_calls = 0

        class AmbiguousSession(FakeSession):
            async def commit(self):
                await super().commit()
                if any(isinstance(row, Flow) for row in self.added):
                    raise ConnectionError("commit response was lost")

        def session_factory():
            nonlocal ambiguous_session, session_calls
            session_calls += 1
            if session_calls == 3:
                ambiguous_session = AmbiguousSession()
                return ambiguous_session
            return FakeSession()

        async def restore_committed(prepared):
            self.assertEqual(len(prepared), 1)
            self.assertIsNotNone(prepared[0].db_flow.id)
            return True

        try:
            with (
                patch("app.engine.AsyncSessionLocal", side_effect=session_factory),
                patch.object(engine, "_restore_committed_batch", side_effect=restore_committed),
            ):
                flow, _ = await engine.ingest({
                    "flow_id": 322,
                    "src": "192.0.2.32:12345",
                    "dst": "198.51.100.32:443",
                    "protocol": "TLS",
                    "packets": 2,
                    "bytes": 128,
                    "duration_ms": 100,
                })

            self.assertIsNotNone(ambiguous_session)
            self.assertEqual(ambiguous_session.commit_count, 1)
            self.assertEqual(flow.id, 1)
            self.assertEqual(engine.totals["flows"], 1)
            self.assertEqual(engine.db_write_retries, 0)
        finally:
            with patch("app.engine.AsyncSessionLocal", side_effect=session_factory):
                await engine.stop()

    async def test_ingest_sanitizer_preserves_features_and_bounds_untrusted_values(self):
        sanitized = _sanitize_flow({
            "type": "flow",
            "flow_id": "42",
            "src": "x" * 300,
            "dst": "198.51.100.10:443",
            "iat_cv": "0.25",
            "iat_autocorr1": "4",
            "payload_entropy": "NaN",
            "dns_query": "q" * 3000,
            "http_ua_entropy": "5.5",
        })

        self.assertNotIn("type", sanitized)
        self.assertEqual(sanitized["flow_id"], 42)
        self.assertEqual(len(sanitized["src"]), 128)
        self.assertEqual(sanitized["iat_cv"], 0.25)
        self.assertEqual(sanitized["iat_autocorr1"], 1.0)
        self.assertEqual(sanitized["payload_entropy"], 0.0)
        self.assertEqual(len(sanitized["dns_query"]), 2048)
        self.assertEqual(sanitized["http_ua_entropy"], 5.5)

    async def test_flows_and_alerts_are_committed_and_broadcast_as_one_batch(self):
        session = FakeSession()
        websocket = FakeWebSocket()
        ws_manager = ConnectionManager()
        ws_manager.active.add(websocket)
        engine = IngestEngine(ws_manager)
        engine.stat_detector = SimpleNamespace(
            evaluate=lambda _features: SimpleNamespace(
                covert_type="DNS",
                score=0.8,
                reasons=["synthetic test alert"],
            )
        )
        engine.ml_detector = SimpleNamespace(score=lambda _features: 0.0, close=lambda: None)
        records = [
            {
                "flow_id": index,
                "src": f"192.0.2.{index}:12345",
                "dst": "198.51.100.10:443",
                "protocol": "TLS",
                "packets": 2,
                "bytes": 128,
                "duration_ms": 100,
            }
            for index in (1, 2)
        ]

        try:
            with patch("app.engine.AsyncSessionLocal", return_value=session):
                results = await engine.ingest_many(records)

            self.assertEqual(len(results), 2)
            self.assertEqual(session.commit_count, 2)
            self.assertEqual(engine.totals["flows"], 2)
            self.assertEqual(engine.totals["alerts"], 2)
            self.assertEqual(len(websocket.messages), 1)
            self.assertEqual(websocket.messages[0]["type"], "batch")
            self.assertEqual(
                [event["type"] for event in websocket.messages[0]["events"]],
                ["flow", "alert", "flow", "alert"],
            )
        finally:
            with patch("app.engine.AsyncSessionLocal", return_value=session):
                await engine.stop()

    async def test_transient_database_failure_retries_without_dropping_the_batch(self):
        persisted = FakeSession()

        class FailingSession(FakeSession):
            async def commit(self):
                raise ConnectionError("temporary database outage")

        engine = IngestEngine(ConnectionManager())
        session_calls = 0

        def session_factory():
            nonlocal session_calls
            session_calls += 1
            if session_calls == 3:
                return FailingSession()
            return persisted

        try:
            with (
                patch("app.engine.AsyncSessionLocal", side_effect=session_factory),
                patch("app.engine.INGEST_DB_RETRY_BASE_S", 0),
            ):
                flow, _ = await engine.ingest({
                    "flow_id": 321,
                    "src": "192.0.2.31:12345",
                    "dst": "198.51.100.31:443",
                    "protocol": "TLS",
                    "packets": 2,
                    "bytes": 128,
                    "duration_ms": 100,
                })

            self.assertEqual(flow.id, 1)
            self.assertEqual(persisted.commit_count, 2)
            self.assertEqual(engine.totals["flows"], 1)
            self.assertEqual(engine.db_write_retries, 1)
            self.assertFalse(engine.db_retrying)
        finally:
            with (
                patch("app.engine.AsyncSessionLocal", side_effect=session_factory),
                patch("app.engine.INGEST_DB_RETRY_BASE_S", 0),
            ):
                await engine.stop()


if __name__ == "__main__":
    unittest.main()
