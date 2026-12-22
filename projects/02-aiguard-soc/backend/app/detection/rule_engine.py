"""Bộ đánh giá luật phát hiện bất thường khai báo (Safe Rule Engine — S09, A05).

Trust Boundary:
- Sử dụng `yaml.safe_load()` khi nạp luật từ `rules_catalog/` (tuyệt đối cấm `yaml.load` không
  an toàn hoặc `eval`/`exec` — S09).
- Đánh giá điều kiện hoàn toàn bằng phép so khớp có cấu trúc + đếm số sự kiện trong cửa sổ trượt
  (`window_seconds`) qua SQLAlchemy parameterized query (A05).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import yaml
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.event import StoredSecurityEvent
from app.models.rule import DetectionRule


@dataclass(frozen=True, slots=True)
class RuleMatchResult:
    """Thông tin luật đã khớp ngưỡng để chuyển tiếp sang `IncidentCorrelator`."""

    rule: DetectionRule
    correlation_key: str
    matched_count_in_window: int


def _resolve_group_value(event: StoredSecurityEvent, group_by: str) -> str:
    """Trích xuất giá trị gom nhóm (correlation bucket) từ sự kiện đã lưu."""
    mapping = {
        "actor_id": event.actor_id or event.actor_username or "anonymous",
        "session_id": event.session_id or "no-session",
        "ip_address": event.ip_address or "unknown-ip",
        "source_service": event.source_service,
        "global": "global",
    }
    return str(mapping.get(group_by, "anonymous"))


def _matches_predicate(event: StoredSecurityEvent, condition: dict[str, Any]) -> bool:
    """So khớp sự kiện với bộ điều kiện khai báo của luật (không dùng eval — S09)."""
    min_risk = int(condition.get("min_risk_score", 0) or 0)
    if event.enriched_risk_score < min_risk:
        return False

    if condition.get("require_chain_failure") and event.chain_verified is not False:
        return False

    threat_ids = condition.get("threat_ids") or []
    if threat_ids and (event.threat_id or "") not in threat_ids:
        return False

    categories = condition.get("categories") or []
    if categories and event.category not in categories:
        return False

    decisions = condition.get("decisions") or []
    if decisions and event.decision not in decisions:
        return False

    actions_contains = condition.get("actions_contains") or []
    if actions_contains and not any(
        sub.lower() in event.action.lower() for sub in actions_contains
    ):
        return False

    return True


class RuleEngine:
    """Nạp luật từ YAML Catalog vào DB và đánh giá sự kiện theo cửa sổ trượt thời gian."""

    @staticmethod
    async def seed_rules_from_catalog(
        session: AsyncSession,
        catalog_dir: Path,
    ) -> int:
        """Đọc toàn bộ file `*.yaml` bằng `yaml.safe_load` và chèn idempotent vào bảng luật."""
        if not catalog_dir.exists() or not catalog_dir.is_dir():
            return 0

        existing_keys = set(
            (await session.execute(select(DetectionRule.rule_key))).scalars().all()
        )
        inserted = 0

        for yaml_file in sorted(catalog_dir.glob("*.yaml")):
            raw_doc = yaml.safe_load(yaml_file.read_text(encoding="utf-8")) or {}
            rules_list = raw_doc.get("rules", []) if isinstance(raw_doc, dict) else []
            for item in rules_list:
                if not isinstance(item, dict) or "rule_key" not in item:
                    continue
                key = str(item["rule_key"]).strip()
                if not key or key in existing_keys:
                    continue
                session.add(
                    DetectionRule(
                        rule_key=key,
                        name=str(item.get("name") or key),
                        description=str(item.get("description") or ""),
                        enabled=bool(item.get("enabled", True)),
                        severity=str(item.get("severity") or "high"),
                        threat_id=item.get("threat_id"),
                        threshold_count=max(1, int(item.get("threshold_count", 1))),
                        window_seconds=max(10, int(item.get("window_seconds", 300))),
                        group_by=str(item.get("group_by") or "actor_id"),
                        condition_json=dict(item.get("condition") or {}),
                    )
                )
                existing_keys.add(key)
                inserted += 1

        if inserted > 0:
            await session.flush()
        return inserted

    async def evaluate_event(
        self,
        session: AsyncSession,
        event: StoredSecurityEvent,
    ) -> list[RuleMatchResult]:
        """Đánh giá một sự kiện mới lưu trên toàn bộ các luật đang bật (`enabled=True`)."""
        active_rules = list(
            (await session.execute(select(DetectionRule).where(DetectionRule.enabled.is_(True))))
            .scalars()
            .all()
        )
        matches: list[RuleMatchResult] = []
        now = datetime.now(UTC)

        for rule in active_rules:
            condition = rule.condition_json or {}
            if not _matches_predicate(event, condition):
                continue

            group_val = _resolve_group_value(event, rule.group_by)
            correlation_key = f"{rule.rule_key}:{rule.group_by}={group_val}"

            if rule.threshold_count <= 1:
                matches.append(
                    RuleMatchResult(
                        rule=rule,
                        correlation_key=correlation_key,
                        matched_count_in_window=1,
                    )
                )
                continue

            # Đếm số sự kiện khớp cùng điều kiện + cùng bucket trong cửa sổ `window_seconds`
            window_start = now - timedelta(seconds=rule.window_seconds)
            count_stmt = select(func.count(StoredSecurityEvent.id)).where(
                StoredSecurityEvent.received_at >= window_start,
                StoredSecurityEvent.enriched_risk_score >= int(condition.get("min_risk_score", 0)),
            )

            threat_ids = condition.get("threat_ids") or []
            if threat_ids:
                count_stmt = count_stmt.where(StoredSecurityEvent.threat_id.in_(threat_ids))
            decisions = condition.get("decisions") or []
            if decisions:
                count_stmt = count_stmt.where(StoredSecurityEvent.decision.in_(decisions))

            if rule.group_by == "actor_id" and event.actor_id:
                count_stmt = count_stmt.where(StoredSecurityEvent.actor_id == event.actor_id)
            elif rule.group_by == "session_id" and event.session_id:
                count_stmt = count_stmt.where(StoredSecurityEvent.session_id == event.session_id)
            elif rule.group_by == "ip_address" and event.ip_address:
                count_stmt = count_stmt.where(StoredSecurityEvent.ip_address == event.ip_address)
            elif rule.group_by == "source_service":
                count_stmt = count_stmt.where(
                    StoredSecurityEvent.source_service == event.source_service
                )

            count_in_window = int((await session.execute(count_stmt)).scalar_one())
            if count_in_window >= rule.threshold_count:
                matches.append(
                    RuleMatchResult(
                        rule=rule,
                        correlation_key=correlation_key,
                        matched_count_in_window=count_in_window,
                    )
                )

        return matches
