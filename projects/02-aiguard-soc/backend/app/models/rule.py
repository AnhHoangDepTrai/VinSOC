"""ORM Model cho Luật phát hiện bất thường dạng khai báo (Declarative Detection Rules — S09)."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import JSON, Boolean, DateTime, Integer, String, Text, Uuid
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import SOCBase


def _utcnow() -> datetime:
    return datetime.now(UTC)


class DetectionRule(SOCBase):
    """Luật phát hiện bất thường nạp từ YAML hoặc tạo qua Rule Manager API (KHÔNG dùng eval/exec).

    Why (S09):
        Thay vì cho phép viết biểu thức Python tự do dễ gây RCE, mọi điều kiện luật được lưu dưới
        dạng JSON khai báo chặt chẽ (`threat_ids`, `actions`, `decisions`, `min_risk_score`,
        `threshold_count`, `window_seconds`, `group_by`).
    """

    __tablename__ = "detection_rules"

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    rule_key: Mapped[str] = mapped_column(String(128), unique=True, index=True, nullable=False)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, index=True)
    severity: Mapped[str] = mapped_column(String(32), nullable=False, default="high")
    threat_id: Mapped[str | None] = mapped_column(String(16), nullable=True, index=True)

    # Tham số ngưỡng và cửa sổ trượt phục vụ phát hiện brute-force (ví dụ 3 lần T01 trong 300s)
    threshold_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    window_seconds: Mapped[int] = mapped_column(Integer, nullable=False, default=300)
    group_by: Mapped[str] = mapped_column(String(64), nullable=False, default="actor_id")
    condition_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow
    )
