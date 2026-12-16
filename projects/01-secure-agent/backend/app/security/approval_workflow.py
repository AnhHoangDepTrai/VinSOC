"""Human-in-the-Loop (HITL) Approval Workflow Service (T05, T07).

Giải quyết triệt để 3 lỗ hổng kinh điển của quy trình phê duyệt hành động rủi ro cao:
1. **Chống TOCTOU (Time-of-Check to Time-of-Use)**:
   Khi tạo vé `PENDING`, hệ thống băm SHA-256 trên `(requester_id, tool_name, canonical_args)` lưu
   vào `arguments_hash`. Nếu Admin duyệt câu SQL A nhưng kẻ tấn công gửi lại câu SQL B cùng
   `approval_id` đó, hash không khớp -> chặn đứng lập tức.
2. **Chống Replay Attack**:
   Mỗi `approval_id` chỉ được sử dụng **ĐÚNG 1 LẦN**. Ngay khi xác thực hợp lệ trước khi chạy
   tool, trạng thái chuyển nguyên tử sang `CONSUMED` kèm `consumed_at`.
3. **Separation of Duties (T05)**:
   Người gửi yêu cầu KHÔNG được phép tự duyệt vé của chính mình (chặn leo thang đặc quyền nội bộ).
"""

from __future__ import annotations

import hmac
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

from sqlalchemy import desc, func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings, get_settings
from app.core.security import compute_tool_args_hash
from app.models.approval import ApprovalStatus, ToolApproval, ToolRiskLevel
from app.models.user import User
from app.security.rbac import RBACEngine


class ApprovalWorkflowError(Exception):
    """Ngoại lệ cơ sở cho các vi phạm trong quy trình phê duyệt Human-in-the-Loop."""


class ApprovalNotFoundError(ApprovalWorkflowError):
    """Không tìm thấy mã phê duyệt `approval_id` trong hệ thống."""


class ApprovalSelfReviewError(ApprovalWorkflowError):
    """Vi phạm Separation of Duties: người yêu cầu cố tình tự phê duyệt hành động của mình (T05)."""


class ApprovalVerificationError(ApprovalWorkflowError):
    """Vé phê duyệt không hợp lệ (chưa duyệt, hết hạn, sai requester, TOCTOU hoặc Replay - T07)."""


def _ensure_utc(dt: datetime) -> datetime:
    """Chuẩn hóa timestamp trả về từ SQLite/PostgreSQL về timezone-aware UTC."""
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


class ApprovalWorkflowService:
    """Quản lý trọn vòng đời vé phê duyệt `PENDING -> APPROVED/REJECTED -> CONSUMED/EXPIRED`."""

    def __init__(self, *, settings: Settings | None = None) -> None:
        self._settings = settings or get_settings()

    async def create_pending_approval(
        self,
        session: AsyncSession,
        *,
        requester: User,
        tool_name: str,
        risk_level: ToolRiskLevel,
        arguments: dict[str, Any],
        justification: str = "",
        session_id: UUID | None = None,
        auto_commit: bool = True,
    ) -> ToolApproval:
        """Tạo mới (hoặc tái sử dụng vé PENDING còn hạn trùng khớp) cho tác vụ rủi ro cao."""
        now = datetime.now(UTC)
        args_hash = compute_tool_args_hash(
            requester_id=str(requester.id),
            tool_name=tool_name,
            arguments=arguments,
        )

        # Chống spam hàng đợi ApprovalQueue: nếu đã có vé PENDING còn hạn y hệt thì trả lại vé đó
        existing_stmt = (
            select(ToolApproval)
            .where(
                ToolApproval.requester_id == requester.id,
                ToolApproval.tool_name == tool_name,
                ToolApproval.arguments_hash == args_hash,
                ToolApproval.status == ApprovalStatus.PENDING.value,
                ToolApproval.expires_at > now,
            )
            .order_by(desc(ToolApproval.created_at))
            .limit(1)
        )
        existing = (await session.execute(existing_stmt)).scalar_one_or_none()
        if existing is not None:
            return existing

        ticket = ToolApproval(
            requester_id=requester.id,
            session_id=session_id,
            tool_name=tool_name,
            risk_level=risk_level.value,
            arguments_json=arguments,
            arguments_hash=args_hash,
            justification=justification or f"High-risk execution requested for tool '{tool_name}'.",
            status=ApprovalStatus.PENDING.value,
            expires_at=now + timedelta(minutes=self._settings.approval_ttl_minutes),
        )
        session.add(ticket)
        await session.flush()
        if auto_commit:
            await session.commit()
        return ticket

    async def decide_approval(
        self,
        session: AsyncSession,
        *,
        approval_id: UUID,
        approver: User,
        decision: str,
        reason: str,
        allow_self_approval: bool = False,
        auto_commit: bool = True,
    ) -> ToolApproval:
        """Phê duyệt hoặc từ chối một vé `PENDING` kèm cưỡng chế RBAC và Separation of Duties."""
        # Bước 1: Chỉ Admin / Security Analyst có quyền `approvals:review` mới được thao tác
        RBACEngine.assert_can_review_approvals(approver)

        ticket = await session.get(ToolApproval, approval_id)
        if ticket is None:
            raise ApprovalNotFoundError(f"Approval ticket '{approval_id}' not found.")

        # Bước 2: Separation of Duties — cấm tự yêu cầu rồi tự ký duyệt (T05)
        if not allow_self_approval and ticket.requester_id == approver.id:
            raise ApprovalSelfReviewError(
                "Separation of Duties violation: requester cannot approve their own ticket."
            )

        if ticket.status != ApprovalStatus.PENDING.value:
            raise ApprovalVerificationError(
                f"Cannot decide approval in terminal/non-pending status '{ticket.status}'."
            )

        now = datetime.now(UTC)
        if _ensure_utc(ticket.expires_at) <= now:
            ticket.status = ApprovalStatus.EXPIRED.value
            if auto_commit:
                await session.commit()
            raise ApprovalVerificationError("Approval ticket has expired before review.")

        normalized_decision = decision.lower().strip()
        if normalized_decision not in (
            ApprovalStatus.APPROVED.value,
            ApprovalStatus.REJECTED.value,
        ):
            raise ApprovalVerificationError(f"Invalid approval decision '{decision}'.")

        ticket.status = normalized_decision
        ticket.approver_id = approver.id
        ticket.decision_reason = reason.strip()
        ticket.decided_at = now
        await session.flush()
        if auto_commit:
            await session.commit()
        return ticket

    async def verify_and_consume_approval(
        self,
        session: AsyncSession,
        *,
        approval_id: UUID,
        requester_id: UUID,
        tool_name: str,
        arguments: dict[str, Any],
        auto_commit: bool = True,
    ) -> ToolApproval:
        """Xác thực đủ 7 chốt chặn bảo mật và đánh dấu `CONSUMED` ngay (chống TOCTOU/Replay).

        Lưu ý: Phải gọi hàm này NGAY TRƯỚC KHI chạy thân hàm tool bên trong `@require_tool_auth`.
        """
        ticket = await session.get(ToolApproval, approval_id)
        if ticket is None:
            raise ApprovalVerificationError(f"Approval ticket '{approval_id}' does not exist.")

        # Chốt 1: Đúng người đã xin phê duyệt (chống đánh cắp/dùng ké approval_id của user khác)
        if ticket.requester_id != requester_id:
            raise ApprovalVerificationError(
                "Approval ticket belongs to a different user (ownership mismatch)."
            )

        # Chốt 2: Đúng công cụ đã được duyệt
        if ticket.tool_name != tool_name:
            raise ApprovalVerificationError(
                f"Approval ticket is bound to tool '{ticket.tool_name}', not '{tool_name}'."
            )

        # Chốt 3: Chống Replay Attack (vé đã bị tiêu thụ ở lần chạy trước)
        if ticket.status == ApprovalStatus.CONSUMED.value or ticket.consumed_at is not None:
            raise ApprovalVerificationError(
                "Approval ticket has already been consumed (replay attack blocked)."
            )

        # Chốt 4: Trạng thái bắt buộc phải là APPROVED
        if ticket.status != ApprovalStatus.APPROVED.value:
            raise ApprovalVerificationError(
                f"Approval ticket is not approved (current status: '{ticket.status}')."
            )

        # Chốt 5: Kiểm tra thời hạn hiệu lực (TTL)
        now = datetime.now(UTC)
        if _ensure_utc(ticket.expires_at) <= now:
            ticket.status = ApprovalStatus.EXPIRED.value
            if auto_commit:
                await session.commit()
            raise ApprovalVerificationError("Approval ticket has expired.")

        # Chốt 6: Đối chiếu SHA-256 của tham số thực tế với `arguments_hash` (chống TOCTOU!)
        expected_hash = compute_tool_args_hash(
            requester_id=str(requester_id),
            tool_name=tool_name,
            arguments=arguments,
        )
        if not hmac.compare_digest(ticket.arguments_hash, expected_hash):
            raise ApprovalVerificationError(
                "Tool arguments hash mismatch: parameters were modified after approval (TOCTOU)."
            )

        # Chốt 7: Tiêu thụ một lần NGUYÊN TỬ (Compare-And-Swap ở tầng DB chống race condition)
        consume_stmt = (
            update(ToolApproval)
            .where(
                ToolApproval.id == approval_id,
                ToolApproval.requester_id == requester_id,
                ToolApproval.tool_name == tool_name,
                ToolApproval.arguments_hash == expected_hash,
                ToolApproval.status == ApprovalStatus.APPROVED.value,
                ToolApproval.consumed_at.is_(None),
            )
            .values(status=ApprovalStatus.CONSUMED.value, consumed_at=now)
        )
        res = await session.execute(consume_stmt)
        if int(res.rowcount or 0) != 1:
            raise ApprovalVerificationError(
                "Approval ticket was concurrently consumed (replay attack blocked)."
            )
        if auto_commit:
            await session.commit()
        await session.refresh(ticket)
        return ticket

    async def expire_stale_approvals(self, session: AsyncSession) -> int:
        """Quét và chuyển trạng thái tất cả các vé quá hạn sang `EXPIRED`."""
        now = datetime.now(UTC)
        stmt = (
            update(ToolApproval)
            .where(
                ToolApproval.status.in_(
                    [ApprovalStatus.PENDING.value, ApprovalStatus.APPROVED.value]
                ),
                ToolApproval.expires_at <= now,
            )
            .values(status=ApprovalStatus.EXPIRED.value)
        )
        result = await session.execute(stmt)
        await session.commit()
        return int(result.rowcount or 0)

    async def list_approvals(
        self,
        session: AsyncSession,
        *,
        status: str | None = None,
        requester_id: UUID | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[int, list[ToolApproval]]:
        """Truy vấn danh sách vé phê duyệt có lọc theo trạng thái/người gửi cho ApprovalQueue UI."""
        base_stmt = select(ToolApproval)
        count_stmt = select(func.count(ToolApproval.id))

        if status:
            base_stmt = base_stmt.where(ToolApproval.status == status)
            count_stmt = count_stmt.where(ToolApproval.status == status)
        if requester_id:
            base_stmt = base_stmt.where(ToolApproval.requester_id == requester_id)
            count_stmt = count_stmt.where(ToolApproval.requester_id == requester_id)

        total = int((await session.execute(count_stmt)).scalar_one())
        rows = list(
            (
                await session.execute(
                    base_stmt.order_by(desc(ToolApproval.created_at)).offset(offset).limit(limit)
                )
            )
            .scalars()
            .all()
        )
        return total, rows
