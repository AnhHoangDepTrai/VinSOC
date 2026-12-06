"""Resilient Asynchronous Event Exporter (Project 01 AgentShield -> Project 02 AIGuard SOC).

Tuân thủ tuyệt đối Rule #3 (`GEMINI.md`):
- Gửi sự kiện bảo mật bất đồng bộ qua `httpx.AsyncClient` tới `POST /api/v1/ingest` của Project 02
  theo đúng Pydantic schema chuẩn hóa tại `packages/shared-schemas/security_event.py`.
- Xử lý lỗi mạng, timeout, HTTP 4xx/5xx hoàn toàn cô lập để KHÔNG BAO GIỜ làm gián đoạn hay
  rollback quá trình ghi Audit Log cục bộ tại Project 01.

Cơ chế giảm điểm yếu thực chiến (10-year InfoSec Engineering):
1. Transactional Outbox Sweeper: Không dùng fire-and-forget mù quáng dễ rớt log khi SOC restart;
   đọc theo thứ tự FIFO từ bảng `audit_export_outbox` và chỉ đánh dấu `DELIVERED` khi SOC trả 2xx.
2. No-Redirect Hardening (`follow_redirects=False`): Chống rò rỉ header `X-API-Key` nếu đích bị
   chuyển hướng (SSRF / Open Redirect protection).
3. Poison-Pill Isolation: Nếu 1 bản ghi lỗi schema cục bộ, chỉ cô lập bản ghi đó sang `DEAD_LETTER`
   chứ không làm tắc cả hàng đợi sự kiện phía sau.
4. Exponential Backoff + Circuit Breaker: Tự động giãn nhịp và ngắt mạch tạm thời khi Project 02
   sập kéo dài, tránh cạn kiệt socket/CPU của AgentShield mà vẫn giữ an toàn 100% sự kiện trong DB.
"""

from __future__ import annotations

import asyncio
import contextlib
import secrets
import time
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from uuid import UUID

import httpx
import structlog
from pydantic import ValidationError
from security_event import IngestEventBatch, SecurityEvent
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.config import Settings, get_settings
from app.models.audit import AuditExportOutbox, OutboxStatus

logger = structlog.get_logger(__name__)

_MAX_ERROR_TEXT_LENGTH = 500
_MAX_BACKOFF_SECONDS = 300.0


@dataclass(frozen=True, slots=True)
class ExportBatchResult:
    """Kết quả thống kê của một chu kỳ đẩy sự kiện sang Project 02."""

    attempted: int = 0
    delivered: int = 0
    failed: int = 0
    dead_lettered: int = 0
    skipped_circuit_open: bool = False
    http_status: int | None = None
    error: str | None = None


def _truncate_error(message: str) -> str:
    """Cắt gọn chuỗi lỗi để tránh phình DB khi server đích trả trang HTML lỗi lớn."""
    clean = message.replace("\r", " ").replace("\n", " ").strip()
    if len(clean) <= _MAX_ERROR_TEXT_LENGTH:
        return clean
    return f"{clean[: _MAX_ERROR_TEXT_LENGTH - 3]}..."


def _compute_backoff_seconds(attempts: int, *, base_seconds: float = 2.0) -> float:
    """Tính thời gian chờ lũy thừa kèm jitter chống hiệu ứng Thundering Herd khi SOC phục hồi."""
    # Dùng secrets.randbelow thay random.uniform để tránh cảnh báo S311/B311 từ Ruff/Bandit
    jitter = secrets.randbelow(1000) / 1000.0
    delay = (base_seconds * (2 ** max(attempts - 1, 0))) + jitter
    return min(delay, _MAX_BACKOFF_SECONDS)


class SOCEventExporter:
    """Worker bất đồng bộ đẩy SecurityEvent từ Outbox sang Project 02 AIGuard SOC."""

    def __init__(
        self,
        *,
        session_factory: async_sessionmaker[AsyncSession] | None = None,
        settings: Settings | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        poll_interval_seconds: float = 5.0,
        batch_size: int = 50,
        circuit_failure_threshold: int = 5,
        circuit_cooldown_seconds: float = 30.0,
    ) -> None:
        self._session_factory = session_factory
        self._settings = settings or get_settings()
        self._transport = transport
        self._poll_interval = poll_interval_seconds
        self._batch_size = batch_size

        # Hàng đợi tín hiệu đánh thức (bounded) — chỉ mang Outbox ID để kích hoạt gửi ngay lập tức
        # thay vì giữ payload lớn trong RAM; nếu tràn hàng đợi, poller định kỳ vẫn quét từ DB.
        self._wakeup_queue: asyncio.Queue[UUID] = asyncio.Queue(
            maxsize=self._settings.soc_queue_maxsize
        )
        self._stop_event = asyncio.Event()
        self._worker_task: asyncio.Task[None] | None = None
        self._client: httpx.AsyncClient | None = None

        # Trạng thái Circuit Breaker bảo vệ tài nguyên Project 01 khi Project 02 mất kết nối
        self._circuit_failure_threshold = circuit_failure_threshold
        self._circuit_cooldown_seconds = circuit_cooldown_seconds
        self._consecutive_failures = 0
        self._circuit_open_until: float = 0.0

    @property
    def is_circuit_open(self) -> bool:
        """Kiểm tra Circuit Breaker hiện có đang ở trạng thái ngắt mạch hay không."""
        return time.monotonic() < self._circuit_open_until

    def _record_success(self) -> None:
        """Đóng lại mạch (reset lỗi liên tiếp) ngay khi SOC phản hồi 2xx thành công."""
        self._consecutive_failures = 0
        self._circuit_open_until = 0.0

    def _record_failure(self) -> None:
        """Ghi nhận lỗi kết nối/5xx và mở mạch tạm thời nếu vượt ngưỡng cho phép."""
        self._consecutive_failures += 1
        if self._consecutive_failures >= self._circuit_failure_threshold:
            self._circuit_open_until = time.monotonic() + self._circuit_cooldown_seconds
            logger.warning(
                "soc_exporter_circuit_opened",
                consecutive_failures=self._consecutive_failures,
                cooldown_seconds=self._circuit_cooldown_seconds,
                target_url=self._settings.soc_ingest_url,
            )

    def _build_headers(self) -> dict[str, str]:
        """Tạo HTTP headers chuẩn hóa để xác thực nội bộ với Project 02."""
        return {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "X-API-Key": self._settings.soc_api_key,
            "X-Source-Service": "agentshield",
            "X-Schema-Version": "1.0",
        }

    def _get_or_create_client(self) -> httpx.AsyncClient:
        """Khởi tạo lazy `httpx.AsyncClient` dùng chung pool với cấu hình bảo mật chặt."""
        if self._client is None or self._client.is_closed:
            timeout_sec = self._settings.soc_export_timeout_seconds
            self._client = httpx.AsyncClient(
                timeout=httpx.Timeout(
                    timeout=timeout_sec,
                    connect=min(2.0, timeout_sec),
                ),
                # Cấm tự động follow redirect để không bao giờ lộ X-API-Key sang host ngoài ý muốn
                follow_redirects=False,
                headers=self._build_headers(),
                transport=self._transport,
            )
        return self._client

    def notify_new_event(self, outbox_id: UUID) -> None:
        """Đánh thức worker gửi ngay sự kiện mới (non-blocking, tuyệt đối không raise exception)."""
        try:
            self._wakeup_queue.put_nowait(outbox_id)
        except asyncio.QueueFull:
            # An toàn tuyệt đối: sự kiện đã nằm bền vững trong bảng `audit_export_outbox`,
            # worker sẽ tự động quét lại ở chu kỳ kế tiếp nên không mất dữ liệu.
            logger.debug("soc_exporter_wakeup_queue_full", outbox_id=str(outbox_id))

    async def start(self) -> None:
        """Khởi động background worker (gắn vào FastAPI lifespan startup)."""
        if self._worker_task is not None and not self._worker_task.done():
            return
        self._stop_event.clear()
        self._get_or_create_client()
        self._worker_task = asyncio.create_task(self._run_loop(), name="soc-event-exporter")
        logger.info("soc_exporter_started", target_url=self._settings.soc_ingest_url)

    async def stop(self) -> None:
        """Dừng worker an toàn (graceful shutdown): cố gắng đẩy nốt 1 lô cuối và đóng HTTP pool."""
        self._stop_event.set()
        if self._worker_task is not None:
            self._worker_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._worker_task
            self._worker_task = None

        # Đẩy vét 1 lô cuối trước khi tắt tiến trình nếu có session_factory và mạch đang đóng
        if self._session_factory is not None and not self.is_circuit_open:
            with contextlib.suppress(Exception):
                await self.flush_pending_batch()

        await self.aclose()
        logger.info("soc_exporter_stopped")

    async def aclose(self) -> None:
        """Đóng kết nối `httpx.AsyncClient` giải phóng socket."""
        if self._client is not None and not self._client.is_closed:
            await self._client.aclose()
        self._client = None

    async def _run_loop(self) -> None:
        """Vòng lặp nền: đánh thức ngay khi có sự kiện mới hoặc định kỳ quét Outbox để retry."""
        while not self._stop_event.is_set():
            try:
                # Chờ tín hiệu sự kiện mới tối đa `poll_interval` giây
                with contextlib.suppress(TimeoutError):
                    await asyncio.wait_for(
                        self._wakeup_queue.get(),
                        timeout=self._poll_interval,
                    )
                    # Xả nhanh các tín hiệu gộp trong hàng đợi để gửi gom thành 1 batch HTTP
                    while not self._wakeup_queue.empty():
                        with contextlib.suppress(asyncio.QueueEmpty):
                            self._wakeup_queue.get_nowait()

                if self._session_factory is not None:
                    await self.flush_pending_batch()
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # pragma: no cover - defensive loop resilience
                logger.error("soc_exporter_loop_unexpected_error", error=str(exc))
                await asyncio.sleep(1.0)

    async def export_events_direct(self, events: list[SecurityEvent]) -> ExportBatchResult:
        """Gửi trực tiếp danh sách `SecurityEvent` tới Project 02 mà không đi qua bảng Outbox.

        Hữu ích cho cảnh báo khẩn cấp (ví dụ phát hiện T08 tampering khi DB có dấu hiệu bị sửa)
        hoặc kiểm thử tích hợp. Luôn bắt mọi lỗi mạng/timeout an toàn.
        """
        if not events:
            return ExportBatchResult()

        if self.is_circuit_open:
            return ExportBatchResult(
                attempted=len(events),
                skipped_circuit_open=True,
                error="Circuit breaker is open",
            )

        batch_envelope = IngestEventBatch(events=events)
        client = self._get_or_create_client()

        try:
            response = await client.post(
                self._settings.soc_ingest_url,
                json=batch_envelope.model_dump(mode="json"),
            )
        except httpx.HTTPError as exc:
            self._record_failure()
            err_msg = _truncate_error(f"{type(exc).__name__}: {exc}")
            logger.warning(
                "soc_export_network_error",
                event_count=len(events),
                target_url=self._settings.soc_ingest_url,
                error=err_msg,
            )
            return ExportBatchResult(
                attempted=len(events),
                failed=len(events),
                error=err_msg,
            )

        if 200 <= response.status_code < 300:
            self._record_success()
            return ExportBatchResult(
                attempted=len(events),
                delivered=len(events),
                http_status=response.status_code,
            )

        err_msg = _truncate_error(f"HTTP {response.status_code}: {response.text}")
        if response.status_code in (400, 422):
            # Lỗi schema 400/422 là lỗi vĩnh viễn -> không mở circuit breaker hệ thống
            logger.error(
                "soc_export_schema_rejected",
                status_code=response.status_code,
                error=err_msg,
            )
            return ExportBatchResult(
                attempted=len(events),
                dead_lettered=len(events),
                http_status=response.status_code,
                error=err_msg,
            )

        self._record_failure()
        logger.warning(
            "soc_export_http_failure",
            status_code=response.status_code,
            event_count=len(events),
            error=err_msg,
        )
        return ExportBatchResult(
            attempted=len(events),
            failed=len(events),
            http_status=response.status_code,
            error=err_msg,
        )

    async def flush_pending_batch(
        self,
        session_factory: async_sessionmaker[AsyncSession] | None = None,
    ) -> ExportBatchResult:
        """Quét 1 lô bản ghi sẵn sàng từ `audit_export_outbox` và đẩy sang Project 02.

        Bảo đảm an toàn:
        - Cô lập từng bản ghi lỗi schema (poison pill) sang `DEAD_LETTER`.
        - Áp dụng exponential backoff khi gặp lỗi tạm thời (timeout / 5xx / 429 / 401).
        - Tự động chuyển sang `DEAD_LETTER` khi vượt `soc_export_max_retries`.
        """
        factory = session_factory or self._session_factory
        if factory is None:
            raise ValueError("session_factory must be configured to flush the outbox.")

        if self.is_circuit_open:
            return ExportBatchResult(skipped_circuit_open=True, error="Circuit breaker is open")

        now = datetime.now(UTC)

        async with factory() as session:
            # Lấy theo thứ tự FIFO để Correlator bên Project 02 dựng đúng timeline tấn công
            stmt = (
                select(AuditExportOutbox)
                .where(
                    AuditExportOutbox.status.in_(
                        [OutboxStatus.PENDING.value, OutboxStatus.FAILED.value]
                    ),
                    AuditExportOutbox.next_retry_at <= now,
                )
                .order_by(AuditExportOutbox.created_at.asc())
                .limit(self._batch_size)
            )
            # Trên PostgreSQL đa-worker, dùng FOR UPDATE SKIP LOCKED để không gửi trùng 1 batch
            if session.bind is not None and session.bind.dialect.name == "postgresql":
                stmt = stmt.with_for_update(skip_locked=True)
            rows = list((await session.execute(stmt)).scalars().all())
            if not rows:
                return ExportBatchResult()

            # Bước 1: Kiểm duyệt từng payload theo schema `SecurityEvent` (cô lập poison pill)
            valid_rows: list[AuditExportOutbox] = []
            valid_events: list[SecurityEvent] = []
            poison_count = 0

            for row in rows:
                try:
                    event_obj = SecurityEvent.model_validate(row.event_payload_json)
                    valid_rows.append(row)
                    valid_events.append(event_obj)
                except ValidationError as exc:
                    row.status = OutboxStatus.DEAD_LETTER.value
                    row.attempts += 1
                    row.last_error = _truncate_error(f"Local schema validation failed: {exc}")
                    row.updated_at = now
                    poison_count += 1
                    logger.error(
                        "soc_outbox_poison_pill_isolated",
                        outbox_id=str(row.id),
                        audit_log_id=str(row.audit_log_id),
                        error=row.last_error,
                    )

            if not valid_rows:
                await session.commit()
                return ExportBatchResult(attempted=len(rows), dead_lettered=poison_count)

            # Bước 2: Đẩy toàn bộ lô hợp lệ sang Project 02 qua `httpx.AsyncClient`
            send_result = await self.export_events_direct(valid_events)
            finished_at = datetime.now(UTC)

            # Bước 3: Cập nhật trạng thái trên `audit_export_outbox` (KHÔNG chạm `audit_logs`)
            if send_result.delivered == len(valid_rows):
                for row in valid_rows:
                    row.status = OutboxStatus.DELIVERED.value
                    row.attempts += 1
                    row.delivered_at = finished_at
                    row.last_error = None
                    row.updated_at = finished_at
                await session.commit()
                return ExportBatchResult(
                    attempted=len(rows),
                    delivered=len(valid_rows),
                    dead_lettered=poison_count,
                    http_status=send_result.http_status,
                )

            if send_result.dead_lettered > 0:
                for row in valid_rows:
                    row.status = OutboxStatus.DEAD_LETTER.value
                    row.attempts += 1
                    row.last_error = send_result.error
                    row.updated_at = finished_at
                await session.commit()
                return ExportBatchResult(
                    attempted=len(rows),
                    dead_lettered=poison_count + len(valid_rows),
                    http_status=send_result.http_status,
                    error=send_result.error,
                )

            # Lỗi tạm thời (timeout / connection error / 5xx / 429 / 401): tăng attempts & hẹn retry
            failed_count = 0
            dead_letter_overflow = 0
            for row in valid_rows:
                row.attempts += 1
                row.last_error = send_result.error
                row.updated_at = finished_at
                if row.attempts >= self._settings.soc_export_max_retries:
                    row.status = OutboxStatus.DEAD_LETTER.value
                    dead_letter_overflow += 1
                else:
                    row.status = OutboxStatus.FAILED.value
                    backoff = _compute_backoff_seconds(row.attempts)
                    row.next_retry_at = finished_at + timedelta(seconds=backoff)
                    failed_count += 1

            await session.commit()
            return ExportBatchResult(
                attempted=len(rows),
                failed=failed_count,
                dead_lettered=poison_count + dead_letter_overflow,
                http_status=send_result.http_status,
                error=send_result.error,
            )
