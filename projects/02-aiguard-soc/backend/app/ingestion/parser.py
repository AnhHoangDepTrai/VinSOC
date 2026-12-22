"""Bộ chuẩn hóa Log đầu vào (Normalization Parser) cho Project 02 — AIGuard SOC (S01, A06).

Trust Boundary:
- Mọi dữ liệu gửi tới `POST /api/v1/ingest` (kể cả từ Project 01 hay nguồn AI/SIEM khác) đều là
  untrusted input (`S01`).
- Hỗ trợ 3 định dạng đầu vào và đưa tất cả về chuẩn `SecurityEvent` (`security_event.py`):
  1. `IngestEventBatch`: `{"events": [...]}` (định dạng chính từ Project 01 `SOCEventExporter`).
  2. `SecurityEvent` đơn lẻ.
  3. Generic JSON security log (từ các nguồn AI gateway khác): ánh xạ an toàn sang `SecurityEvent`.
- Cô lập lỗi từng bản ghi (poison isolation): 1 bản ghi hỏng trong lô không làm mất các bản ghi tốt.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from pydantic import ValidationError
from security_event import (
    ActorContext,
    EventCategory,
    EventDecision,
    EventSeverity,
    IngestEventBatch,
    SecurityEvent,
    ThreatID,
)

_SEVERITY_ALIAS: dict[str, EventSeverity] = {
    "debug": EventSeverity.INFO,
    "info": EventSeverity.INFO,
    "informational": EventSeverity.INFO,
    "low": EventSeverity.LOW,
    "warn": EventSeverity.MEDIUM,
    "warning": EventSeverity.MEDIUM,
    "medium": EventSeverity.MEDIUM,
    "high": EventSeverity.HIGH,
    "error": EventSeverity.HIGH,
    "critical": EventSeverity.CRITICAL,
    "fatal": EventSeverity.CRITICAL,
}

_SENSITIVE_KEYS = frozenset({"password", "secret", "token", "api_key", "authorization", "cookie"})


def _redact_sensitive_fields(obj: Any, *, depth: int = 0) -> Any:
    """Phòng vệ sâu (S08): lọc secret nguyên bản nếu nguồn log bên thứ 3 lỡ gửi kèm."""
    if depth > 5:
        return "[TRUNCATED]"
    if isinstance(obj, dict):
        cleaned: dict[str, Any] = {}
        for k, v in obj.items():
            ks = str(k)
            if any(s in ks.lower().replace("-", "_") for s in _SENSITIVE_KEYS):
                cleaned[ks] = "[REDACTED_BY_SOC]"
            else:
                cleaned[ks] = _redact_sensitive_fields(v, depth=depth + 1)
        return cleaned
    if isinstance(obj, list):
        return [_redact_sensitive_fields(i, depth=depth + 1) for i in obj]
    return obj


@dataclass(frozen=True, slots=True)
class ParseResult:
    """Kết quả chuẩn hóa kèm danh sách lỗi theo chỉ số bản ghi bị từ chối."""

    events: list[SecurityEvent] = field(default_factory=list)
    rejected_count: int = 0
    errors: list[str] = field(default_factory=list)


def _normalize_generic_log(raw: dict[str, Any]) -> SecurityEvent:
    """Chuyển đổi bản ghi JSON từ nguồn AI ngoài chuẩn sang `SecurityEvent` v1.0."""
    raw_sev = str(raw.get("severity") or raw.get("level") or "info").lower().strip()
    severity = _SEVERITY_ALIAS.get(raw_sev, EventSeverity.INFO)

    raw_threat = raw.get("threat_id")
    threat_id: ThreatID | None = None
    if isinstance(raw_threat, str) and raw_threat.upper() in {t.value for t in ThreatID}:
        threat_id = ThreatID(raw_threat.upper())

    raw_decision = str(raw.get("decision") or "allow").lower().strip()
    decision = (
        EventDecision(raw_decision)
        if raw_decision in {d.value for d in EventDecision}
        else EventDecision.ALLOW
    )

    raw_category = str(raw.get("category") or "system").lower().strip()
    category = (
        EventCategory(raw_category)
        if raw_category in {c.value for c in EventCategory}
        else EventCategory.SYSTEM
    )

    message = str(raw.get("message") or raw.get("msg") or "").strip()[:1000]
    action = str(raw.get("action") or raw.get("event_type") or "external.event").strip()[:128]
    if not message:
        raise ValueError("Generic log entry is missing required 'message' field.")

    actor = ActorContext(
        user_id=str(raw["user_id"])[:128] if raw.get("user_id") else None,
        username=str(raw["username"])[:128] if raw.get("username") else None,
        role=str(raw["role"])[:64] if raw.get("role") else None,
        ip_address=str(raw["ip_address"])[:64] if raw.get("ip_address") else None,
    )

    raw_details = raw.get("details") if isinstance(raw.get("details"), dict) else {}
    return SecurityEvent(
        source_service=str(raw.get("source_service") or "external-ai-source")[:64],
        environment=str(raw.get("environment") or "development")[:32],
        category=category,
        action=action,
        decision=decision,
        severity=severity,
        threat_id=threat_id,
        risk_score=max(0, min(int(raw.get("risk_score", 0)), 100)),
        message=message,
        actor=actor,
        details=_redact_sensitive_fields(raw_details),
    )


def parse_ingest_payload(raw_payload: dict[str, Any]) -> ParseResult:
    """Chuẩn hóa payload JSON từ `POST /api/v1/ingest` thành danh sách `SecurityEvent` hợp lệ."""
    if not isinstance(raw_payload, dict):
        return ParseResult(rejected_count=1, errors=["Payload must be a JSON object."])

    # Nhánh 1: Gói lô chuẩn `IngestEventBatch` từ Project 01 (`{"events": [...]}`)
    if "events" in raw_payload:
        raw_events = raw_payload["events"]
        if not isinstance(raw_events, list) or len(raw_events) == 0 or len(raw_events) > 500:
            return ParseResult(
                rejected_count=1,
                errors=["'events' must be a non-empty list with at most 500 items."],
            )
        # Thử validate nhanh toàn lô trước (happy path tốc độ cao)
        try:
            batch = IngestEventBatch.model_validate(raw_payload)
            sanitized = [
                ev.model_copy(update={"details": _redact_sensitive_fields(ev.details)})
                for ev in batch.events
            ]
            return ParseResult(events=sanitized)
        except ValidationError:
            # Có phần tử lỗi trong lô -> parse từng phần tử để cô lập bản ghi hỏng
            valid: list[SecurityEvent] = []
            errors: list[str] = []
            for idx, item in enumerate(raw_events):
                if not isinstance(item, dict):
                    errors.append(f"events[{idx}]: must be an object.")
                    continue
                try:
                    ev = SecurityEvent.model_validate(item)
                    valid.append(
                        ev.model_copy(update={"details": _redact_sensitive_fields(ev.details)})
                    )
                except ValidationError as exc:
                    errors.append(f"events[{idx}]: {exc.error_count()} validation error(s).")
            return ParseResult(events=valid, rejected_count=len(errors), errors=errors)

    # Nhánh 2: Sự kiện chuẩn `SecurityEvent` đơn lẻ
    if "schema_version" in raw_payload or ("category" in raw_payload and "decision" in raw_payload):
        try:
            ev = SecurityEvent.model_validate(raw_payload)
            sanitized_ev = ev.model_copy(update={"details": _redact_sensitive_fields(ev.details)})
            return ParseResult(events=[sanitized_ev])
        except ValidationError as exc:
            return ParseResult(rejected_count=1, errors=[f"Invalid SecurityEvent: {exc}"])

    # Nhánh 3: Log JSON nguồn ngoài (chuyển đổi mềm sang chuẩn `SecurityEvent`)
    try:
        return ParseResult(events=[_normalize_generic_log(raw_payload)])
    except (ValueError, TypeError) as exc:
        return ParseResult(rejected_count=1, errors=[f"Unsupported log payload: {exc}"])
