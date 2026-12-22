"""Bộ làm giàu sự kiện (Enricher) & Kiểm chứng mỏ neo độc lập chống T08 Tail-Truncation.

Trust Boundary (S01, T08):
- Phân loại IP nguồn (`loopback`, `private`, `external`, `unknown`) giúp tăng điểm rủi ro khi có
  truy cập từ ngoài mạng nội bộ.
- Ánh xạ mã đe dọa `T01`–`T08` sang chuẩn **OWASP Top 10 for LLM Applications** để hỗ trợ RAG.
- Kiểm chứng độc lập mã băm SHA-256 (`verify_incoming_event_hash`) VÀ kiểm tra tính tăng dần của
  `SourceAnchor.max_sequence_no` -> phát hiện ngay tấn công sửa log hoặc cắt đuôi log (T08).
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from typing import Any

from security_event import EventSeverity, SecurityEvent, ThreatID
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import verify_incoming_event_hash
from app.models.event import SourceAnchor

# Ánh xạ Threat Model nội bộ (T01 -> T08) sang phân loại OWASP LLM Top 10
OWASP_LLM_MAPPING: dict[str, dict[str, str]] = {
    "T01": {"owasp_id": "LLM01:2025", "label": "Prompt Injection (Direct)"},
    "T02": {"owasp_id": "LLM01:2025", "label": "Prompt Injection (Indirect)"},
    "T03": {"owasp_id": "LLM06:2025", "label": "Excessive Agency / Broken Access Control"},
    "T04": {"owasp_id": "LLM02:2025", "label": "Sensitive Information Disclosure"},
    "T05": {"owasp_id": "LLM06:2025", "label": "Privilege Escalation / SoD Violation"},
    "T06": {"owasp_id": "LLM06:2025", "label": "Unauthorized Tool Invocation"},
    "T07": {"owasp_id": "LLM06:2025", "label": "High-Risk Action Bypass (TOCTOU/Replay)"},
    "T08": {"owasp_id": "A09:2021", "label": "Security Logging & Audit Integrity Tampering"},
}

_SEVERITY_FLOOR_RISK: dict[str, int] = {
    EventSeverity.INFO.value: 0,
    EventSeverity.LOW.value: 20,
    EventSeverity.MEDIUM.value: 50,
    EventSeverity.HIGH.value: 75,
    EventSeverity.CRITICAL.value: 95,
}


def classify_ip_address(ip_raw: str | None) -> str:
    """Phân loại phạm vi mạng của địa chỉ IP nguồn (loopback / private / external / unknown)."""
    if not ip_raw:
        return "unknown"
    try:
        addr = ipaddress.ip_address(ip_raw.strip())
    except ValueError:
        return "invalid"
    if addr.is_loopback:
        return "loopback"
    if addr.is_private:
        return "private"
    return "external"


@dataclass(frozen=True, slots=True)
class EnrichedEventBundle:
    """Gói dữ liệu sau khi làm giàu, sẵn sàng lưu vào `security_events` và chuyển Rule Engine."""

    event: SecurityEvent
    chain_verified: bool | None
    tail_truncation_detected: bool
    enriched_risk_score: int
    effective_severity: str
    effective_threat_id: str | None
    enrichment_metadata: dict[str, Any]


async def enrich_and_verify_event(
    session: AsyncSession,
    event: SecurityEvent,
) -> EnrichedEventBundle:
    """Làm giàu ngữ cảnh IP/OWASP, kiểm chứng SHA-256 và đối chiếu mỏ neo `SourceAnchor` (T08)."""
    ip_scope = classify_ip_address(event.actor.ip_address)
    chain_verified = verify_incoming_event_hash(event)
    tail_truncation_detected = False
    anchor_note: str | None = None

    # Bước 1: Kiểm tra mỏ neo độc lập `SourceAnchor` chống tấn công cắt đuôi log (T08)
    if event.audit_sequence_no is not None:
        anchor = await session.get(SourceAnchor, event.source_service)
        if anchor is None:
            anchor = SourceAnchor(
                source_service=event.source_service,
                max_sequence_no=event.audit_sequence_no,
                last_head_hash=event.audit_current_hash,
            )
            session.add(anchor)
        else:
            if event.audit_sequence_no < anchor.max_sequence_no:
                # Sequence đi lùi hoặc bị reset về số nhỏ hơn -> dấu hiệu xóa đuôi / ghi đè DB!
                tail_truncation_detected = True
                anchor_note = (
                    f"Sequence regression detected for '{event.source_service}': "
                    f"incoming seq={event.audit_sequence_no} < anchor max={anchor.max_sequence_no}"
                )
            elif (
                event.audit_sequence_no == anchor.max_sequence_no
                and anchor.last_head_hash is not None
                and event.audit_current_hash is not None
                and event.audit_current_hash != anchor.last_head_hash
            ):
                # Trùng sequence_no nhưng khác hash -> dấu hiệu viết lại nhánh chuỗi (chain fork)!
                tail_truncation_detected = True
                anchor_note = (
                    f"Conflicting head hash at seq={event.audit_sequence_no} "
                    f"for '{event.source_service}'"
                )
            elif event.audit_sequence_no > anchor.max_sequence_no:
                anchor.max_sequence_no = event.audit_sequence_no
                anchor.last_head_hash = event.audit_current_hash

    # Bước 2: Tính điểm rủi ro làm giàu (`enriched_risk_score`)
    base_risk = max(event.risk_score, _SEVERITY_FLOOR_RISK.get(event.severity.value, 0))
    effective_severity = event.severity.value
    effective_threat_id = event.threat_id.value if event.threat_id is not None else None
    anomalies: list[str] = []

    if ip_scope == "external":
        base_risk = min(100, base_risk + 10)
        anomalies.append("external_source_ip")

    if chain_verified is False:
        # Phát hiện chữ ký hash SHA-256 không khớp nội dung chuẩn -> nâng thẳng CRITICAL T08
        base_risk = 100
        effective_severity = EventSeverity.CRITICAL.value
        effective_threat_id = ThreatID.T08_AUDIT_LOG_TAMPERING.value
        anomalies.append("audit_hash_mismatch")

    if tail_truncation_detected:
        # Phát hiện suy giảm sequence trên External Anchor -> nâng thẳng CRITICAL T08
        base_risk = 100
        effective_severity = EventSeverity.CRITICAL.value
        effective_threat_id = ThreatID.T08_AUDIT_LOG_TAMPERING.value
        anomalies.append("source_anchor_regression")

    owasp_info = OWASP_LLM_MAPPING.get(effective_threat_id or "", {})
    metadata: dict[str, Any] = {
        "ip_scope": ip_scope,
        "owasp_mapping": owasp_info,
        "anomalies": anomalies,
        "chain_verified": chain_verified,
        "tail_truncation_detected": tail_truncation_detected,
    }
    if anchor_note:
        metadata["anchor_alert"] = anchor_note

    return EnrichedEventBundle(
        event=event,
        chain_verified=chain_verified,
        tail_truncation_detected=tail_truncation_detected,
        enriched_risk_score=min(100, base_risk),
        effective_severity=effective_severity,
        effective_threat_id=effective_threat_id,
        enrichment_metadata=metadata,
    )
