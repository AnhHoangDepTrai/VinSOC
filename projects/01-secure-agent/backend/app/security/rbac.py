"""Role-Based Access Control (RBAC) Engine with Default-Deny Semantics (T03, T05).

Nguyên tắc bảo mật:
- Default-Deny: Nếu vai trò không được cấp rõ ràng quyền `Permission`, hệ thống lập tức từ chối.
- Separation of Duties (T05): Quyền duyệt tác vụ rủi ro cao (`approvals:review`) chỉ cấp cho
  `admin` và `security_analyst`; `standard_user` và `auditor` tuyệt đối không thể tự nâng quyền.
- Quyền hạn luôn được đọc từ thực thể `User`/`Role` đã xác thực ở DB backend, KHÔNG BAO GIỜ tin
  vào chuỗi role được truyền trong prompt hay tool arguments của LLM.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from security_event import ThreatID
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.user import Role, RoleName, User


class Permission(StrEnum):
    """Tập quyền nguyên tử (granular permissions) dùng chung cho Gateway và Tool Sandbox."""

    CHAT_USE = "chat:use"
    TOOLS_FILE_READER = "tools:file_reader"
    TOOLS_DB_QUERY = "tools:db_query"
    APPROVALS_REQUEST = "approvals:request"
    APPROVALS_REVIEW = "approvals:review"
    AUDIT_READ = "audit:read"
    AUDIT_VERIFY = "audit:verify"
    POLICY_MANAGE = "policy:manage"
    USERS_MANAGE = "users:manage"


@dataclass(frozen=True, slots=True)
class RolePolicySpec:
    """Cấu hình chuẩn hóa cho một vai trò RBAC khi khởi tạo hệ thống."""

    description: str
    allowed_tools: tuple[str, ...]
    permissions: tuple[Permission, ...]


# Ma trận RBAC mặc định chuẩn hóa theo nguyên tắc đặc quyền tối thiểu (Least Privilege)
DEFAULT_ROLE_POLICIES: dict[RoleName, RolePolicySpec] = {
    RoleName.ADMIN: RolePolicySpec(
        description="System administrator with policy governance and approval review authority.",
        allowed_tools=("file_reader", "db_query"),
        permissions=(
            Permission.CHAT_USE,
            Permission.TOOLS_FILE_READER,
            Permission.TOOLS_DB_QUERY,
            Permission.APPROVALS_REQUEST,
            Permission.APPROVALS_REVIEW,
            Permission.AUDIT_READ,
            Permission.AUDIT_VERIFY,
            Permission.POLICY_MANAGE,
            Permission.USERS_MANAGE,
        ),
    ),
    RoleName.SECURITY_ANALYST: RolePolicySpec(
        description="SOC analyst authorized for investigation tools, audit reads, and HITL review.",
        allowed_tools=("file_reader", "db_query"),
        permissions=(
            Permission.CHAT_USE,
            Permission.TOOLS_FILE_READER,
            Permission.TOOLS_DB_QUERY,
            Permission.APPROVALS_REQUEST,
            Permission.APPROVALS_REVIEW,
            Permission.AUDIT_READ,
            Permission.AUDIT_VERIFY,
        ),
    ),
    RoleName.STANDARD_USER: RolePolicySpec(
        description="Standard employee restricted to sandboxed document reading only.",
        allowed_tools=("file_reader",),
        permissions=(
            Permission.CHAT_USE,
            Permission.TOOLS_FILE_READER,
            Permission.APPROVALS_REQUEST,
        ),
    ),
    RoleName.AUDITOR: RolePolicySpec(
        description="Read-only compliance auditor (zero tool execution rights).",
        allowed_tools=(),
        permissions=(
            Permission.AUDIT_READ,
            Permission.AUDIT_VERIFY,
        ),
    ),
}


class RBACDeniedError(PermissionError):
    """Ngoại lệ bắn ra khi kiểm tra RBAC từ chối truy cập (T03 / T05)."""

    def __init__(
        self,
        message: str,
        *,
        user_id: str | None = None,
        role_name: str | None = None,
        required_permission: str | None = None,
        threat_id: ThreatID = ThreatID.T03_BROKEN_ACCESS_CONTROL,
    ) -> None:
        super().__init__(message)
        self.user_id = user_id
        self.role_name = role_name
        self.required_permission = required_permission
        self.threat_id = threat_id


class RBACEngine:
    """Bộ kiểm tra phân quyền RBAC thống nhất cho API Gateway và Tool Sandbox."""

    @staticmethod
    def has_permission(user: User, permission: Permission | str) -> bool:
        """Kiểm tra người dùng đang hoạt động có sở hữu quyền `permission` hay không."""
        if not user.is_active or user.role is None:
            return False
        perm_value = permission.value if isinstance(permission, Permission) else permission
        return perm_value in (user.role.permissions or [])

    @classmethod
    def assert_permission(
        cls,
        user: User,
        permission: Permission | str,
        *,
        threat_id: ThreatID = ThreatID.T03_BROKEN_ACCESS_CONTROL,
    ) -> None:
        """Cưỡng chế kiểm tra quyền; từ chối lập tức bằng `RBACDeniedError` nếu thiếu quyền."""
        perm_value = permission.value if isinstance(permission, Permission) else permission
        role_name = user.role.name if user.role is not None else "unassigned"

        if not user.is_active:
            raise RBACDeniedError(
                "Account is deactivated.",
                user_id=str(user.id),
                role_name=role_name,
                required_permission=perm_value,
                threat_id=ThreatID.T03_BROKEN_ACCESS_CONTROL,
            )

        if not cls.has_permission(user, perm_value):
            raise RBACDeniedError(
                f"Role '{role_name}' lacks required permission '{perm_value}'.",
                user_id=str(user.id),
                role_name=role_name,
                required_permission=perm_value,
                threat_id=threat_id,
            )

    @classmethod
    def assert_can_review_approvals(cls, user: User) -> None:
        """Cưỡng chế chỉ vai trò quản trị/SOC analyst mới được phê duyệt vé rủi ro cao (T05)."""
        cls.assert_permission(
            user,
            Permission.APPROVALS_REVIEW,
            threat_id=ThreatID.T05_PRIVILEGE_ESCALATION,
        )

    @staticmethod
    async def seed_default_roles(session: AsyncSession) -> dict[str, Role]:
        """Khởi tạo idempotent 4 vai trò RBAC chuẩn nếu chưa tồn tại trong cơ sở dữ liệu."""
        existing_rows = list((await session.execute(select(Role))).scalars().all())
        by_name: dict[str, Role] = {r.name: r for r in existing_rows}

        created_any = False
        for role_enum, spec in DEFAULT_ROLE_POLICIES.items():
            if role_enum.value not in by_name:
                role = Role(
                    name=role_enum.value,
                    description=spec.description,
                    allowed_tools=list(spec.allowed_tools),
                    permissions=[p.value for p in spec.permissions],
                )
                session.add(role)
                by_name[role_enum.value] = role
                created_any = True

        if created_any:
            await session.flush()

        return by_name
