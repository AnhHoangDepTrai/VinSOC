"""Bộ tương quan sự kiện (Incident Correlator) chống bão cảnh báo (Alert Fatigue).

Why:
- Khi kẻ tấn công bắn 10 lệnh Prompt Injection liên tiếp, thay vì tạo 10 Incident rác giống nhau,
  Correlator gom tất cả về **1 Incident đang mở duy nhất** theo `correlation_key`, liên kết đầy
  đủ bằng chứng qua `IncidentEventLink` và tự động nâng mức độ nghiêm trọng (`severity`) nếu có
  sự kiện nghiêm trọng hơn xuất hiện trong cùng chuỗi tấn công.
"""

from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy import desc, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.detection.rule_engine import RuleMatchResult
from app.models.event import StoredSecurityEvent
from app.models.incident import Incident, IncidentEventLink, IncidentStatus

_SEVERITY_RANK: dict[str, int] = {
    "info": 1,
    "low": 2,
    "medium": 3,
    "high": 4,
    "critical": 5,
}
_ACTIVE_STATUSES = (IncidentStatus.OPEN.value, IncidentStatus.INVESTIGATING.value)


class IncidentCorrelator:
    """Gom nhóm các sự kiện khớp luật thành Incident có chuỗi bằng chứng đầy đủ."""

    async def correlate(
        self,
        session: AsyncSession,
        event: StoredSecurityEvent,
        matches: list[RuleMatchResult],
    ) -> list[Incident]:
        """Tạo mới hoặc cập nhật Incident đang mở cho mỗi luật khớp với `event`."""
        touched_incidents: list[Incident] = []
        now = datetime.now(UTC)

        for match in matches:
            rule = match.rule
            stmt = (
                select(Incident)
                .where(
                    Incident.correlation_key == match.correlation_key,
                    Incident.status.in_(_ACTIVE_STATUSES),
                )
                .order_by(desc(Incident.last_seen_at))
                .limit(1)
            )
            incident = (await session.execute(stmt)).scalar_one_or_none()

            # Chọn mức severity cao nhất giữa luật và sự kiện thực tế
            effective_sev = (
                event.severity
                if _SEVERITY_RANK.get(event.severity, 0) > _SEVERITY_RANK.get(rule.severity, 0)
                else rule.severity
            )

            if incident is None:
                actor_label = event.actor_username or event.actor_id or event.source_service
                threats = [t for t in [event.threat_id or rule.threat_id] if t]
                incident = Incident(
                    title=f"[{effective_sev.upper()}] {rule.name} ({actor_label})",
                    description=(
                        f"{rule.description} Triggered by action '{event.action}': {event.message}"
                    ),
                    status=IncidentStatus.OPEN.value,
                    severity=effective_sev,
                    correlation_key=match.correlation_key,
                    primary_rule_key=rule.rule_key,
                    threat_ids_json=threats,
                    rule_keys_json=[rule.rule_key],
                    actor_id=event.actor_id,
                    actor_username=event.actor_username,
                    event_count=max(1, match.matched_count_in_window),
                    max_risk_score=event.enriched_risk_score,
                    first_seen_at=event.event_timestamp,
                    last_seen_at=now,
                )
                session.add(incident)
                await session.flush()
            else:
                incident.event_count += 1
                incident.last_seen_at = now
                incident.max_risk_score = max(incident.max_risk_score, event.enriched_risk_score)
                if _SEVERITY_RANK.get(effective_sev, 0) > _SEVERITY_RANK.get(incident.severity, 0):
                    incident.severity = effective_sev
                if event.threat_id and event.threat_id not in incident.threat_ids_json:
                    incident.threat_ids_json = [*incident.threat_ids_json, event.threat_id]
                if rule.rule_key not in incident.rule_keys_json:
                    incident.rule_keys_json = [*incident.rule_keys_json, rule.rule_key]

            # Gắn liên kết bằng chứng (kiểm tra trùng để an toàn khi nhiều luật cùng khớp)
            link_exists = (
                await session.execute(
                    select(IncidentEventLink).where(
                        IncidentEventLink.incident_id == incident.id,
                        IncidentEventLink.stored_event_id == event.id,
                    )
                )
            ).scalar_one_or_none()
            if link_exists is None:
                session.add(
                    IncidentEventLink(
                        incident_id=incident.id,
                        stored_event_id=event.id,
                        matched_rule_key=rule.rule_key,
                    )
                )

            touched_incidents.append(incident)

        if touched_incidents:
            await session.flush()
        return touched_incidents
