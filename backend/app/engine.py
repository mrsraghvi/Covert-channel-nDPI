from __future__ import annotations

import asyncio
import hmac
import ipaddress
import json
import logging
import math
import os
import sys
import time
from collections import deque
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import delete, func, select
from sqlalchemy.dialects.postgresql import insert as pg_insert

log = logging.getLogger("covertscope.engine")

sys.path.append(str(Path(__file__).resolve().parents[2] / "detection"))
from alert_manager import AlertManager  # noqa: E402
from feature_extractor import extract_features  # noqa: E402
from ml_detector import MLDetector  # noqa: E402
from statistical_detector import StatisticalDetector  # noqa: E402

from .database import Alert, AsyncSessionLocal, Flow, IngestQueue


INGEST_QUEUE_SIZE = 1024
INGEST_BATCH_SIZE = 100
INGEST_BATCH_WAIT_S = 0.025
INGEST_DB_RETRY_BASE_S = 0.25
INGEST_DB_RETRY_MAX_S = 10.0
WS_SEND_TIMEOUT_S = 1.0


_MAX_TEXT_FIELD = 2048   # cap for Text columns (dns_query, http_user_agent, http_url) — the
                          # ingest line itself is already capped at MAX_LINE_BYTES, this just
                          # keeps any single field from dominating a row's storage
_MAX_SHORT_FIELD = 255    # cap for VARCHAR-backed columns (http_host mirrors the DB's own
                          # limit; the rest just guard against a misbehaving/compromised
                          # C engine sending oversized garbage)


def _safe_str(value: Any, max_len: int) -> str | None:
    if value is None:
        return None
    s = str(value)
    return s[:max_len]


def _safe_int(
    value: Any,
    default: int | None = 0,
    lo: int = 0,
    hi: int = 2_000_000_000,
) -> int | None:
    try:
        n = int(value)
    except (TypeError, ValueError):
        return default
    return max(lo, min(hi, n))


def _safe_float(
    value: Any,
    default: float = 0.0,
    lo: float = 0.0,
    hi: float = 1_000_000_000_000.0,
) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError):
        return default
    if not math.isfinite(number):
        return default
    return max(lo, min(hi, number))


def _sanitize_flow(raw_flow: dict[str, Any]) -> dict[str, Any]:
    """The flow-ingest socket accepts JSON from an authenticated peer, but
    'authenticated' isn't the same as 'trusted to be well-formed' — a buggy
    or compromised C engine could still send oversized strings or bogus
    numeric fields. Coerce everything to sane types/bounds before it ever
    reaches an f-string, a DB column, or an int addition, so one bad record
    can't blow up the ingest task (which would otherwise silently drop
    every flow behind it in that connection) or bloat storage."""
    return {
        "flow_id": _safe_int(
            raw_flow.get("flow_id"),
            default=None,
            hi=9_223_372_036_854_775_807,
        ),
        "src": _safe_str(raw_flow.get("src"), 128),
        "dst": _safe_str(raw_flow.get("dst"), 128),
        "l4_proto": _safe_str(raw_flow.get("l4_proto") or "TCP", 8),
        "protocol": _safe_str(raw_flow.get("protocol") or "Unknown", 64),
        "ndpi_proto_id": _safe_int(raw_flow.get("ndpi_proto_id"), default=0, hi=100_000),
        "packets": _safe_int(raw_flow.get("packets"), default=0, hi=100_000_000),
        "bytes": _safe_int(raw_flow.get("bytes"), default=0, hi=1_000_000_000_000),
        "duration_ms": _safe_int(raw_flow.get("duration_ms"), default=0, hi=86_400_000),  # 24h cap
        "iat_mean": _safe_float(raw_flow.get("iat_mean")),
        "iat_variance": _safe_float(raw_flow.get("iat_variance")),
        "iat_cv": _safe_float(raw_flow.get("iat_cv")),
        "iat_autocorr1": _safe_float(raw_flow.get("iat_autocorr1"), lo=-1.0, hi=1.0),
        "iat_bimodal": _safe_float(raw_flow.get("iat_bimodal"), hi=1.0),
        "payload_entropy": _safe_float(raw_flow.get("payload_entropy"), hi=8.0),
        "dns_query": _safe_str(raw_flow.get("dns_query"), _MAX_TEXT_FIELD),
        "dns_entropy": _safe_float(raw_flow.get("dns_entropy"), hi=8.0),
        "dns_qlen": _safe_int(raw_flow.get("dns_qlen"), default=0, hi=_MAX_TEXT_FIELD),
        "dns_qps": _safe_float(raw_flow.get("dns_qps"), hi=1_000_000.0),
        "http_host": _safe_str(raw_flow.get("http_host"), _MAX_SHORT_FIELD),
        "http_user_agent": _safe_str(raw_flow.get("http_user_agent"), _MAX_TEXT_FIELD),
        "http_url": _safe_str(raw_flow.get("http_url"), _MAX_TEXT_FIELD),
        "http_ua_entropy": _safe_float(raw_flow.get("http_ua_entropy"), hi=8.0),
        "icmp_payload_len": _safe_int(raw_flow.get("icmp_payload_len"), default=0, hi=1_000_000),
        "icmp_payload_entropy": _safe_float(raw_flow.get("icmp_payload_entropy"), hi=8.0),
        "covert_flags": _safe_int(raw_flow.get("covert_flags"), default=0, hi=0xFFFFFFFF),
    }


class ConnectionManager:
    """Tracks active websocket clients and broadcasts JSON messages."""

    def __init__(self):
        self.active: set = set()

    async def connect(self, ws):
        await ws.accept()
        self.active.add(ws)

    def disconnect(self, ws):
        self.active.discard(ws)

    async def broadcast(self, message: dict):
        await self._send(message)

    async def broadcast_batch(self, messages: list[dict]):
        if messages:
            await self._send({"type": "batch", "events": messages})

    async def _send(self, message: dict):
        clients = tuple(self.active)
        results = await asyncio.gather(
            *(
                asyncio.wait_for(ws.send_json(message), timeout=WS_SEND_TIMEOUT_S)
                for ws in clients
            ),
            return_exceptions=True,
        )
        for ws, result in zip(clients, results):
            if isinstance(result, BaseException):
                log.warning("Disconnecting websocket client after send failure: %s", result)
                self.disconnect(ws)


@dataclass
class _PendingFlow:
    raw_flow: dict[str, Any]
    queue_id: UUID
    result: asyncio.Future | None = None


@dataclass
class _PreparedFlow:
    pending: _PendingFlow
    raw_flow: dict[str, Any]
    features: Any
    alert: Any
    final_score: float
    is_covert: bool
    src_ip: str
    dst_ip: str
    is_blocked: bool
    now: float
    db_flow: Flow
    db_alert: Alert | None = None


class IngestEngine:
    """Central place a flow record lands, regardless of whether it came
    from the C nDPI engine's TCP socket or the built-in traffic simulator.
    Runs it through both detectors, batches persistence, and pushes live
    updates to connected dashboard clients."""

    def __init__(self, ws_manager: ConnectionManager):
        self.ws_manager = ws_manager
        self.stat_detector = StatisticalDetector()
        self.ml_detector = MLDetector()
        self.alert_manager = AlertManager()
        self.capture_active = False
        self.capture_mode = "stopped"
        self._flow_counter = 0
        self.totals = {"packets": 0, "bytes": 0, "flows": 0, "alerts": 0}
        self._rate_window: deque[tuple[int, int, int]] = deque()
        self._ingest_queue: asyncio.Queue[_PendingFlow] = asyncio.Queue(
            maxsize=INGEST_QUEUE_SIZE
        )
        self._queued_ids: set[UUID] = set()
        self._start_lock = asyncio.Lock()
        self._stage_lock = asyncio.Lock()
        self._queue_space_available = asyncio.Event()
        self._queue_space_available.set()
        self.durable_pending = 0
        self._worker_task: asyncio.Task | None = None
        self.db_retrying = False
        self.db_write_retries = 0
        # ip -> reason, kept in memory for a cheap per-flow lookup on the hot
        # ingest path. The database row is the source of truth; this is a
        # cache of it populated at startup and kept in sync by
        # block_ip()/unblock_ip() (called from the API layer, see main.py).
        self.blocked_ips: dict[str, str | None] = {}

    def is_blocked(self, ip: str | None) -> bool:
        return bool(ip) and ip in self.blocked_ips

    @property
    def ingest_queue_depth(self) -> int:
        return self._ingest_queue.qsize()

    @property
    def durable_queue_capacity(self) -> int:
        return self._ingest_queue.maxsize + INGEST_BATCH_SIZE

    def block_ip(self, ip: str, reason: str | None = None):
        self.blocked_ips[ip] = reason

    def unblock_ip(self, ip: str):
        self.blocked_ips.pop(ip, None)

    async def start(self) -> None:
        async with self._start_lock:
            if self._worker_task is not None and not self._worker_task.done():
                return
            await self._load_durable_queue()
            self._worker_task = asyncio.create_task(
                self._run_ingest_worker(),
                name="covertscope-ingest-worker",
            )

    async def stop(self) -> None:
        if self._worker_task is None:
            return
        await self._ingest_queue.join()
        self._worker_task.cancel()
        try:
            await self._worker_task
        except asyncio.CancelledError:
            pass
        self._worker_task = None
        await asyncio.to_thread(self.ml_detector.close)

    async def enqueue(self, raw_flow: dict[str, Any]) -> None:
        """Queue a flow with backpressure; completion is reported in logs."""
        await self._enqueue_flows([raw_flow], wait_for_results=False)

    async def enqueue_many(self, raw_flows: list[dict[str, Any]]) -> None:
        """Durably queue a set of flows before returning to the producer."""
        await self._enqueue_flows(raw_flows, wait_for_results=False)

    async def ingest_many(
        self, raw_flows: list[dict[str, Any]]
    ) -> list[tuple[Flow, Any]]:
        """Queue flows and wait for their persisted results in input order."""
        if not raw_flows:
            return []
        pending = await self._enqueue_flows(raw_flows, wait_for_results=True)
        results = await asyncio.gather(
            *(item.result for item in pending), return_exceptions=True
        )
        for result in results:
            if isinstance(result, BaseException):
                raise result
        return results

    async def _enqueue_flows(
        self, raw_flows: list[dict[str, Any]], wait_for_results: bool
    ) -> list[_PendingFlow]:
        if not raw_flows:
            return []
        await self.start()
        loop = asyncio.get_running_loop()
        pending = [
            _PendingFlow(
                raw_flow=_sanitize_flow(raw_flow),
                queue_id=uuid4(),
                result=loop.create_future() if wait_for_results else None,
            )
            for raw_flow in raw_flows
        ]
        batch_size = self._ingest_queue.maxsize
        for offset in range(0, len(pending), batch_size):
            batch = pending[offset:offset + batch_size]
            await self._persist_pending(batch)
            self._queued_ids.update(item.queue_id for item in batch)
            await asyncio.shield(self._put_pending(batch))
        return pending

    async def _put_pending(self, pending: list[_PendingFlow]) -> None:
        for item in pending:
            await self._ingest_queue.put(item)

    async def _persist_pending(self, pending: list[_PendingFlow]) -> None:
        if len(pending) > self._ingest_queue.maxsize:
            raise ValueError("ingest batch exceeds the configured queue capacity")
        attempt = 0
        while True:
            self._queue_space_available.clear()
            wait_for_space = False
            try:
                async with self._stage_lock:
                    async with AsyncSessionLocal() as session:
                        queue_ids = [item.queue_id for item in pending]
                        existing_result = await session.execute(
                            select(IngestQueue.id).where(
                                IngestQueue.id.in_(queue_ids)
                            )
                        )
                        existing = set(existing_result.scalars().all())
                        count_result = await session.execute(
                            select(func.count()).select_from(IngestQueue)
                        )
                        queue_count = count_result.scalar() or 0
                        missing = [
                            item for item in pending
                            if item.queue_id not in existing
                        ]

                        if not missing:
                            self.durable_pending = queue_count
                        elif queue_count + len(missing) > self.durable_queue_capacity:
                            self.durable_pending = queue_count
                            wait_for_space = True
                        else:
                            rows = [
                                {"id": item.queue_id, "raw_flow": item.raw_flow}
                                for item in missing
                            ]
                            statement = pg_insert(IngestQueue).values(rows)
                            await session.execute(
                                statement.on_conflict_do_nothing(
                                    index_elements=[IngestQueue.id]
                                )
                            )
                            await session.commit()
                            self.durable_pending = queue_count + len(missing)
                            self.db_retrying = False

                        if self.durable_pending < self.durable_queue_capacity:
                            self._queue_space_available.set()
                        else:
                            self._queue_space_available.clear()

                if wait_for_space:
                    await self._queue_space_available.wait()
                    continue
                self.db_retrying = False
                return
            except asyncio.CancelledError:
                raise
            except Exception:
                attempt += 1
                self.db_retrying = True
                self.db_write_retries += 1
                delay = min(
                    INGEST_DB_RETRY_BASE_S * (2 ** min(attempt - 1, 6)),
                    INGEST_DB_RETRY_MAX_S,
                )
                log.exception(
                    "Could not persist %d flow(s) to the ingest queue; retrying "
                    "in %.2fs (attempt %d)",
                    len(pending),
                    delay,
                    attempt,
                )
                await asyncio.sleep(delay)

    async def _load_durable_queue(self) -> None:
        self._queued_ids.clear()
        async with AsyncSessionLocal() as session:
            count_result = await session.execute(
                select(func.count()).select_from(IngestQueue)
            )
            self.durable_pending = count_result.scalar() or 0
            if self.durable_pending < self.durable_queue_capacity:
                self._queue_space_available.set()
            else:
                self._queue_space_available.clear()
            result = await session.execute(
                select(IngestQueue)
                .order_by(IngestQueue.enqueued_at, IngestQueue.id)
                .limit(self._ingest_queue.maxsize)
            )
            rows = result.scalars().all()
        for row in rows:
            if row.id in self._queued_ids:
                continue
            if self._ingest_queue.full():
                break
            item = _PendingFlow(raw_flow=row.raw_flow, queue_id=row.id)
            self._queued_ids.add(item.queue_id)
            self._ingest_queue.put_nowait(item)

    async def _fill_durable_queue(self) -> None:
        available = self._ingest_queue.maxsize - self._ingest_queue.qsize()
        if available <= 0:
            return
        statement = select(IngestQueue).order_by(
            IngestQueue.enqueued_at, IngestQueue.id
        )
        if self._queued_ids:
            statement = statement.where(~IngestQueue.id.in_(self._queued_ids))
        attempt = 0
        while True:
            try:
                async with AsyncSessionLocal() as session:
                    result = await session.execute(statement.limit(available))
                    rows = result.scalars().all()
                self.db_retrying = False
                break
            except asyncio.CancelledError:
                raise
            except Exception:
                attempt += 1
                self.db_retrying = True
                self.db_write_retries += 1
                delay = min(
                    INGEST_DB_RETRY_BASE_S * (2 ** min(attempt - 1, 6)),
                    INGEST_DB_RETRY_MAX_S,
                )
                log.exception(
                    "Could not reload pending ingest rows; retrying in %.2fs "
                    "(attempt %d)",
                    delay,
                    attempt,
                )
                await asyncio.sleep(delay)
        for row in rows:
            if row.id in self._queued_ids:
                continue
            if self._ingest_queue.full():
                break
            item = _PendingFlow(raw_flow=row.raw_flow, queue_id=row.id)
            self._queued_ids.add(item.queue_id)
            self._ingest_queue.put_nowait(item)

    async def ingest(self, raw_flow: dict[str, Any]) -> tuple[Flow, Any]:
        """Backward-compatible single-flow API for callers needing a result."""
        [result] = await self.ingest_many([raw_flow])
        return result

    async def _run_ingest_worker(self) -> None:
        loop = asyncio.get_running_loop()
        while True:
            batch = [await self._ingest_queue.get()]
            deadline = loop.time() + INGEST_BATCH_WAIT_S
            while len(batch) < INGEST_BATCH_SIZE:
                remaining = deadline - loop.time()
                if remaining <= 0:
                    break
                try:
                    batch.append(
                        await asyncio.wait_for(self._ingest_queue.get(), remaining)
                    )
                except asyncio.TimeoutError:
                    break

            processed = False
            try:
                await self._process_batch(batch)
                processed = True
            except Exception as exc:
                log.exception("Could not process an ingest batch of %d flow(s)", len(batch))
                for item in batch:
                    if item.result is not None and not item.result.done():
                        item.result.set_exception(exc)
            finally:
                for _ in batch:
                    self._ingest_queue.task_done()
            if processed:
                for item in batch:
                    self._queued_ids.discard(item.queue_id)
                await self._fill_durable_queue()

    def _prepare_flow(self, pending: _PendingFlow) -> _PreparedFlow:
        raw_flow = pending.raw_flow
        self._flow_counter += 1
        flow_id = raw_flow.get("flow_id") or self._flow_counter

        features = extract_features(raw_flow)
        stat_result = self.stat_detector.evaluate(features)
        ml_score = self.ml_detector.score(features)
        alert = self.alert_manager.evaluate(
            flow_id=flow_id,
            covert_type=stat_result.covert_type,
            stat_score=stat_result.score,
            ml_score=ml_score,
            reasons=stat_result.reasons,
        )

        final_score = self.alert_manager.combine(stat_result.score, ml_score)
        is_covert = final_score >= self.alert_manager.alert_threshold

        src_ip, src_port = _split_endpoint(raw_flow.get("src"))
        dst_ip, dst_port = _split_endpoint(raw_flow.get("dst"))
        src_ip = src_ip or "0.0.0.0"
        dst_ip = dst_ip or "0.0.0.0"
        is_blocked = self.is_blocked(src_ip) or self.is_blocked(dst_ip)
        src_address = ipaddress.ip_address(src_ip)
        dst_address = ipaddress.ip_address(dst_ip)

        now = time.time()
        db_flow = Flow(
            ingest_id=pending.queue_id,
            flow_uid=flow_id,
            src_ip=src_address,
            src_port=src_port,
            dst_ip=dst_address,
            dst_port=dst_port,
            l4_proto=raw_flow.get("l4_proto", "TCP"),
            ndpi_protocol=raw_flow.get("protocol", "Unknown"),
            ndpi_proto_id=raw_flow.get("ndpi_proto_id", 0),
            packets=raw_flow.get("packets", 0),
            bytes=raw_flow.get("bytes", 0),
            duration_ms=raw_flow.get("duration_ms", 0),
            iat_mean=features.iat_mean,
            iat_variance=features.iat_variance,
            iat_cv=features.iat_cv,
            iat_autocorr1=features.iat_autocorr1,
            payload_entropy=features.payload_entropy,
            avg_pkt_len=features.avg_pkt_len,
            dns_query=raw_flow.get("dns_query"),
            dns_entropy=features.dns_entropy,
            dns_qlen=features.dns_qlen,
            dns_qps=features.dns_qps,
            http_host=raw_flow.get("http_host"),
            http_user_agent=raw_flow.get("http_user_agent"),
            http_url=raw_flow.get("http_url"),
            http_ua_entropy=features.http_ua_entropy,
            icmp_payload_len=features.icmp_payload_len,
            icmp_payload_entropy=features.icmp_payload_entropy,
            covert_flags=raw_flow.get("covert_flags", 0),
            anomaly_score=final_score,
            is_covert=is_covert,
            blocked=is_blocked,
        )
        return _PreparedFlow(
            pending=pending,
            raw_flow=raw_flow,
            features=features,
            alert=alert,
            final_score=final_score,
            is_covert=is_covert,
            src_ip=src_ip,
            dst_ip=dst_ip,
            is_blocked=is_blocked,
            now=now,
            db_flow=db_flow,
        )

    async def _process_batch(self, batch: list[_PendingFlow]) -> None:
        prepared = []
        rejected_ids = []
        for item in batch:
            try:
                prepared.append(self._prepare_flow(item))
            except Exception as exc:
                log.exception("Rejected invalid flow record")
                rejected_ids.append(item.queue_id)
                if item.result is not None and not item.result.done():
                    item.result.set_exception(exc)

        if not prepared:
            await self._delete_durable_rows(rejected_ids)
            return

        queue_ids = [item.queue_id for item in batch]
        flow_values = [
            {
                key: value
                for key, value in item.db_flow.__dict__.items()
                if key not in {"_sa_instance_state", "id"}
            }
            for item in prepared
        ]
        attempt = 0
        while True:
            for item, values in zip(prepared, flow_values):
                item.db_flow = Flow(**values)
                item.db_alert = None
            try:
                async with self._stage_lock:
                    try:
                        async with AsyncSessionLocal() as session:
                            session.add_all([item.db_flow for item in prepared])
                            await session.flush()
                            for item in prepared:
                                if item.alert:
                                    item.db_alert = Alert(
                                        flow_id=item.db_flow.id,
                                        covert_type=item.alert.covert_type,
                                        stat_score=item.alert.stat_score,
                                        ml_score=item.alert.ml_score,
                                        final_score=item.alert.final_score,
                                        confidence=item.alert.confidence,
                                        reason=item.alert.reason,
                                        recommendation=item.alert.recommendation,
                                    )
                            session.add_all([
                                item.db_alert
                                for item in prepared
                                if item.db_alert is not None
                            ])
                            await session.execute(
                                delete(IngestQueue).where(
                                    IngestQueue.id.in_(queue_ids)
                                )
                            )
                            await session.commit()
                    except asyncio.CancelledError:
                        raise
                    except Exception:
                        try:
                            already_committed = await self._restore_committed_batch(
                                prepared
                            )
                        except asyncio.CancelledError:
                            raise
                        except Exception:
                            log.exception(
                                "Could not verify the outcome of an ingest commit"
                            )
                            already_committed = False
                        if not already_committed:
                            raise
                    self._mark_durable_rows_removed(len(batch))
                    self.db_retrying = False
                break
            except asyncio.CancelledError:
                raise
            except Exception:
                attempt += 1
                self.db_retrying = True
                self.db_write_retries += 1
                delay = min(
                    INGEST_DB_RETRY_BASE_S * (2 ** min(attempt - 1, 6)),
                    INGEST_DB_RETRY_MAX_S,
                )
                log.exception(
                    "Database batch write failed; retaining %d flow(s) and retrying "
                    "in %.2fs (attempt %d)",
                    len(prepared),
                    delay,
                    attempt,
                )
                await asyncio.sleep(delay)

        events = []
        for item in prepared:
            raw_flow = item.raw_flow
            db_flow = item.db_flow
            self.totals["packets"] += db_flow.packets or 0
            self.totals["bytes"] += db_flow.bytes or 0
            self.totals["flows"] += 1
            self._record_rate(db_flow.packets or 0, db_flow.bytes or 0)
            events.append({
                "type": "flow",
                "flow": {
                    "id": db_flow.id,
                    "src": raw_flow.get("src"),
                    "dst": raw_flow.get("dst"),
                    "protocol": db_flow.ndpi_protocol,
                    "packets": db_flow.packets,
                    "bytes": db_flow.bytes,
                    "duration_ms": db_flow.duration_ms,
                    "iat_cv": item.features.iat_cv,
                    "payload_entropy": item.features.payload_entropy,
                    "anomaly_score": item.final_score,
                    "is_covert": item.is_covert,
                    "blocked": item.is_blocked,
                    "ts": item.now,
                },
            })
            if item.alert:
                self.totals["alerts"] += 1
                events.append({
                    "type": "alert",
                    "alert": {
                        "id": item.db_alert.id,
                        "flow_id": db_flow.id,
                        "covert_type": item.alert.covert_type,
                        "final_score": item.alert.final_score,
                        "confidence": item.alert.confidence,
                        "reason": item.alert.reason,
                        "recommendation": item.alert.recommendation,
                        "src_ip": item.src_ip,
                        "dst_ip": item.dst_ip,
                        "ts": item.now,
                    },
                })

        await self.ws_manager.broadcast_batch(events)
        for item in prepared:
            pending = item.pending
            if pending.result is not None and not pending.result.done():
                pending.result.set_result((item.db_flow, item.alert))

    async def _delete_durable_rows(self, queue_ids: list[UUID]) -> None:
        if not queue_ids:
            return
        attempt = 0
        while True:
            try:
                async with self._stage_lock:
                    async with AsyncSessionLocal() as session:
                        await session.execute(
                            delete(IngestQueue).where(
                                IngestQueue.id.in_(queue_ids)
                            )
                        )
                        await session.commit()
                    self._mark_durable_rows_removed(len(queue_ids))
                    self.db_retrying = False
                return
            except asyncio.CancelledError:
                raise
            except Exception:
                attempt += 1
                self.db_retrying = True
                self.db_write_retries += 1
                delay = min(
                    INGEST_DB_RETRY_BASE_S * (2 ** min(attempt - 1, 6)),
                    INGEST_DB_RETRY_MAX_S,
                )
                log.exception(
                    "Could not remove %d rejected flow(s) from the ingest queue; "
                    "retrying in %.2fs (attempt %d)",
                    len(queue_ids),
                    delay,
                    attempt,
                )
                await asyncio.sleep(delay)

    def _mark_durable_rows_removed(self, count: int) -> None:
        self.durable_pending = max(0, self.durable_pending - count)
        if self.durable_pending < self.durable_queue_capacity:
            self._queue_space_available.set()

    async def _restore_committed_batch(
        self, prepared: list[_PreparedFlow]
    ) -> bool:
        ids = [item.pending.queue_id for item in prepared]
        async with AsyncSessionLocal() as session:
            result = await session.execute(
                select(Flow).where(Flow.ingest_id.in_(ids))
            )
            flows = result.scalars().all()
            if len(flows) != len(prepared):
                return False
            flow_ids = [flow.id for flow in flows]
            alert_result = await session.execute(
                select(Alert).where(Alert.flow_id.in_(flow_ids))
            )
            alerts = alert_result.scalars().all()

        flow_by_ingest_id = {flow.ingest_id: flow for flow in flows}
        alert_by_flow_id = {alert.flow_id: alert for alert in alerts}
        for item in prepared:
            flow = flow_by_ingest_id.get(item.pending.queue_id)
            if flow is None:
                return False
            item.db_flow = flow
            item.db_alert = alert_by_flow_id.get(flow.id)
        return True

    def _record_rate(self, packets: int, byte_count: int) -> None:
        bucket = int(time.monotonic())
        if self._rate_window and self._rate_window[-1][0] == bucket:
            previous = self._rate_window.pop()
            self._rate_window.append((
                bucket,
                previous[1] + packets,
                previous[2] + byte_count,
            ))
        else:
            self._rate_window.append((bucket, packets, byte_count))
        while self._rate_window and bucket - self._rate_window[0][0] >= 10:
            self._rate_window.popleft()

    def current_rate(self) -> tuple[float, float]:
        now = time.monotonic()
        while self._rate_window and now - self._rate_window[0][0] >= 10:
            self._rate_window.popleft()
        if not self._rate_window:
            return 0.0, 0.0
        span = max(1.0, now - self._rate_window[0][0])
        pkts = sum(r[1] for r in self._rate_window)
        byts = sum(r[2] for r in self._rate_window)
        return pkts / span, byts / span


def _split_endpoint(hostport: str | None) -> tuple[str | None, int | None]:
    if not hostport:
        return None, None
    if hostport.startswith("["):
        end = hostport.find("]")
        if end < 0 or end + 1 >= len(hostport) or hostport[end + 1] != ":":
            return None, None
        address, port_text = hostport[1:end], hostport[end + 2:]
    elif ":" in hostport:
        address, _, port_text = hostport.rpartition(":")
    else:
        return hostport, None
    if not address:
        return None, None
    try:
        port = int(port_text)
    except ValueError:
        return address, None
    return address, port if 0 <= port <= 65535 else None


_INGEST_SECRET_ENV = "COVERTSCOPE_INGEST_SECRET"
MAX_LINE_BYTES = 65536          # a single flow record should never approach this
MAX_BUFFER_BYTES = 262144       # hard cap before we drop the connection (anti-DoS)
AUTH_TIMEOUT_S = 5.0


def _ingest_secret() -> str | None:
    """Shared secret the C nDPI engine must present before any flow records
    are accepted. Unset by default only for zero-config local dev; set it
    (and pass the same value to covert_detector via COVERTSCOPE_INGEST_SECRET)
    for anything beyond a single trusted host."""
    return os.getenv(_INGEST_SECRET_ENV)


async def tcp_ingest_server(engine: IngestEngine, host: str | None = None, port: int = 9999):
    """Listens for newline-delimited JSON flow records from the C nDPI
    engine (covert_channel_detector) and feeds them into the pipeline.

    Wire protocol: if COVERTSCOPE_INGEST_SECRET is set, the first line the
    client sends must be exactly `AUTH <secret>`; anything else (or a
    timeout) closes the connection before any flow data is parsed. This
    stops an arbitrary process that can reach the port from injecting fake
    flows / poisoning the detector or the database.
    """
    host = host or os.getenv("COVERTSCOPE_INGEST_HOST", "0.0.0.0")
    secret = _ingest_secret()
    if not secret:
        log.warning(
            "%s is not set — the flow-ingest socket on :%d will accept "
            "records from any host that can reach it. Set %s (and pass the "
            "same value to covert_detector) for anything beyond an isolated "
            "lab host.",
            _INGEST_SECRET_ENV, port, _INGEST_SECRET_ENV,
        )

    clients: set[asyncio.StreamWriter] = set()
    handlers: set[asyncio.Task] = set()

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        peer = writer.get_extra_info("peername")
        buf = b""
        task = asyncio.current_task()
        clients.add(writer)
        if task is not None:
            handlers.add(task)
        try:
            if secret:
                try:
                    first_line = await asyncio.wait_for(
                        reader.readline(),
                        timeout=AUTH_TIMEOUT_S,
                    )
                except asyncio.TimeoutError:
                    log.warning("ingest auth timeout from %s", peer)
                    return
                presented = first_line.strip()
                expected = f"AUTH {secret}".encode()
                if not presented or not hmac.compare_digest(presented, expected):
                    log.warning("ingest auth failed from %s", peer)
                    return
                log.info("ingest client authenticated: %s", peer)

            while True:
                chunk = await reader.read(4096)
                if not chunk:
                    break
                buf += chunk
                if len(buf) > MAX_BUFFER_BYTES:
                    log.warning("ingest buffer exceeded from %s, dropping connection", peer)
                    break
                records = []
                while b"\n" in buf:
                    line, buf = buf.split(b"\n", 1)
                    line = line.strip()
                    if not line:
                        continue
                    if len(line) > MAX_LINE_BYTES:
                        continue
                    try:
                        record = json.loads(line)
                        if isinstance(record, dict) and record.get("type") == "flow":
                            records.append(record)
                    except json.JSONDecodeError:
                        continue
                if records:
                    await engine.enqueue_many(records)
        finally:
            clients.discard(writer)
            if task is not None:
                handlers.discard(task)
            writer.close()
            with suppress(ConnectionError, OSError):
                await writer.wait_closed()

    server = await asyncio.start_server(handle, host, port)
    try:
        async with server:
            await server.serve_forever()
    finally:
        for writer in tuple(clients):
            writer.close()
        pending_handlers = tuple(handlers)
        if pending_handlers:
            await asyncio.gather(*pending_handlers, return_exceptions=True)
