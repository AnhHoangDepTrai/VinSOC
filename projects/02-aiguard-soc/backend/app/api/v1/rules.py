"""Detection Rule Management Endpoints (Khai báo an toàn, 0 eval/exec — A01, S09)."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_soc_db, verify_analyst_access
from app.models.rule import DetectionRule
from app.schemas.rule import DetectionRuleCreate, DetectionRuleRead, DetectionRuleUpdate

router = APIRouter(prefix="/rules", tags=["Detection Rules"])


@router.get("", response_model=list[DetectionRuleRead])
async def list_rules(
    _analyst: Annotated[str, Depends(verify_analyst_access)],
    db: Annotated[AsyncSession, Depends(get_soc_db)],
) -> list[DetectionRuleRead]:
    """Liệt kê toàn bộ luật phát hiện bất thường hiện hành."""
    rows = list(
        (await db.execute(select(DetectionRule).order_by(DetectionRule.rule_key.asc())))
        .scalars()
        .all()
    )
    return [DetectionRuleRead.model_validate(r) for r in rows]


@router.post("", response_model=DetectionRuleRead, status_code=status.HTTP_201_CREATED)
async def create_rule(
    payload: DetectionRuleCreate,
    _analyst: Annotated[str, Depends(verify_analyst_access)],
    db: Annotated[AsyncSession, Depends(get_soc_db)],
) -> DetectionRuleRead:
    """Tạo mới luật phát hiện dạng khai báo (chặn trùng `rule_key`)."""
    existing = (
        await db.execute(select(DetectionRule).where(DetectionRule.rule_key == payload.rule_key))
    ).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Rule key '{payload.rule_key}' already exists.",
        )

    rule = DetectionRule(
        rule_key=payload.rule_key,
        name=payload.name,
        description=payload.description,
        enabled=payload.enabled,
        severity=payload.severity,
        threat_id=payload.threat_id,
        threshold_count=payload.threshold_count,
        window_seconds=payload.window_seconds,
        group_by=payload.group_by,
        condition_json=payload.condition.model_dump(mode="json"),
    )
    db.add(rule)
    await db.flush()
    await db.commit()
    await db.refresh(rule)
    return DetectionRuleRead.model_validate(rule)


@router.patch("/{rule_key}", response_model=DetectionRuleRead)
async def update_rule(
    rule_key: str,
    payload: DetectionRuleUpdate,
    _analyst: Annotated[str, Depends(verify_analyst_access)],
    db: Annotated[AsyncSession, Depends(get_soc_db)],
) -> DetectionRuleRead:
    """Bật/tắt hoặc tinh chỉnh ngưỡng phát hiện (`threshold_count`, `window_seconds`, severity)."""
    rule = (
        await db.execute(select(DetectionRule).where(DetectionRule.rule_key == rule_key))
    ).scalar_one_or_none()
    if rule is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Rule not found.")

    if payload.enabled is not None:
        rule.enabled = payload.enabled
    if payload.severity is not None:
        rule.severity = payload.severity
    if payload.threshold_count is not None:
        rule.threshold_count = payload.threshold_count
    if payload.window_seconds is not None:
        rule.window_seconds = payload.window_seconds
    if payload.description is not None:
        rule.description = payload.description
    if payload.condition is not None:
        rule.condition_json = payload.condition.model_dump(mode="json")

    await db.flush()
    await db.commit()
    await db.refresh(rule)
    return DetectionRuleRead.model_validate(rule)
