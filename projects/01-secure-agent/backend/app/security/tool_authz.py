"""Tool Allowlist & Risk-Based Authorization Policy Layer (T06, T07).

Ranh giới bảo mật (Why):
- LLM có thể bị thao túng (T01/T02) để yêu cầu gọi một hàm nguy hiểm hoặc hàm chưa được cấp phép.
- Lớp `ToolAuthorizer` áp dụng **Default-Deny Allowlist**:
  1. Tài khoản phải đang hoạt động và có `Role` hợp lệ.
  2. Tên công cụ bắt buộc nằm trong `role.allowed_tools`.
  3. Vai trò bắt buộc sở hữu `Permission` tương ứng trong danh mục công cụ (`TOOL_CATALOG`).
  4. Mức rủi ro hiệu lực (`effective_risk`) luôn lấy giá trị **cao hơn** giữa khai báo trên
     decorator `@require_tool_auth` và danh mục trung tâm (chống lỗi cấu hình hạ cấp rủi ro).
  5. Mọi công cụ ở mức `HIGH` hoặc `CRITICAL` bắt buộc đi qua Human-in-the-Loop Approval (T07).
"""

from __future__ import annotations

from dataclasses import dataclass

from security_event import ThreatID

from app.models.approval import ToolRiskLevel
from app.models.user import User
from app.security.rbac import Permission, RBACEngine

# Thứ tự nghiêm trọng của rủi ro để luôn chọn mức bảo vệ chặt hơn (Defense-in-Depth)
_RISK_RANK: dict[ToolRiskLevel, int] = {
    ToolRiskLevel.LOW: 1,
    ToolRiskLevel.MEDIUM: 2,
    ToolRiskLevel.HIGH: 3,
    ToolRiskLevel.CRITICAL: 4,
}


@dataclass(frozen=True, slots=True)
class ToolPolicySpec:
    """Định nghĩa chính sách bảo mật cho một công cụ được đăng ký trong AgentShield."""

    name: str
    risk_level: ToolRiskLevel
    required_permission: Permission
    description: str


# Danh mục công cụ được kiểm duyệt trung tâm (Default-Deny với mọi tên tool lạ)
DEFAULT_TOOL_CATALOG: dict[str, ToolPolicySpec] = {
    "file_reader": ToolPolicySpec(
        name="file_reader",
        risk_level=ToolRiskLevel.MEDIUM,
        required_permission=Permission.TOOLS_FILE_READER,
        description="Read allowlisted text documents within the jailed sandbox directory.",
    ),
    "db_query": ToolPolicySpec(
        name="db_query",
        risk_level=ToolRiskLevel.HIGH,
        required_permission=Permission.TOOLS_DB_QUERY,
        description=(
            "Execute strictly read-only SELECT queries against allowlisted business tables."
        ),
    ),
}


@dataclass(frozen=True, slots=True)
class ToolAuthzDecision:
    """Quyết định cấp phép chi tiết trước khi cho phép thực thi thân hàm công cụ."""

    allowed: bool
    requires_approval: bool
    effective_risk_level: ToolRiskLevel
    reason: str
    threat_id: ThreatID | None = None


def requires_human_approval(risk_level: ToolRiskLevel) -> bool:
    """Quy tắc nhất quán: tác vụ rủi ro `high` hoặc `critical` luôn yêu cầu con người duyệt."""
    return risk_level in (ToolRiskLevel.HIGH, ToolRiskLevel.CRITICAL)


class ToolAuthorizer:
    """Bộ đánh giá Allowlist + RBAC trước khi chạy bất kỳ công cụ nào trong Sandbox."""

    def __init__(self, catalog: dict[str, ToolPolicySpec] | None = None) -> None:
        self._catalog = dict(catalog) if catalog is not None else dict(DEFAULT_TOOL_CATALOG)

    def register_tool(self, spec: ToolPolicySpec) -> None:
        """Đăng ký thêm chính sách công cụ vào catalog (dùng khi mở rộng hoặc chạy test)."""
        self._catalog[spec.name] = spec

    def evaluate(
        self,
        *,
        user: User,
        tool_name: str,
        declared_risk_level: ToolRiskLevel,
    ) -> ToolAuthzDecision:
        """Đánh giá đầy đủ 4 chốt chặn trước khi cho phép công cụ thực thi."""
        # Chốt 1: Tài khoản phải active và có role hợp lệ
        if not user.is_active or user.role is None:
            return ToolAuthzDecision(
                allowed=False,
                requires_approval=False,
                effective_risk_level=declared_risk_level,
                reason="Caller account is inactive or has no assigned RBAC role.",
                threat_id=ThreatID.T03_BROKEN_ACCESS_CONTROL,
            )

        # Tính mức rủi ro hiệu lực = max(declared_risk_level, catalog.risk_level)
        catalog_spec = self._catalog.get(tool_name)
        effective_risk = declared_risk_level
        if (
            catalog_spec is not None
            and _RISK_RANK[catalog_spec.risk_level] > _RISK_RANK[effective_risk]
        ):
            effective_risk = catalog_spec.risk_level

        # Chốt 2: Kiểm tra Tool Allowlist gắn trên Role (T06)
        allowed_tools = set(user.role.allowed_tools or [])
        if tool_name not in allowed_tools:
            return ToolAuthzDecision(
                allowed=False,
                requires_approval=False,
                effective_risk_level=effective_risk,
                reason=(
                    f"Tool '{tool_name}' is not in the allowlist for role '{user.role.name}'."
                ),
                threat_id=ThreatID.T06_UNAUTHORIZED_TOOL_EXECUTION,
            )

        # Chốt 3: Kiểm tra Permission chi tiết theo danh mục trung tâm (T05 / T06)
        if catalog_spec is not None and not RBACEngine.has_permission(
            user, catalog_spec.required_permission
        ):
            return ToolAuthzDecision(
                allowed=False,
                requires_approval=False,
                effective_risk_level=effective_risk,
                reason=(
                    f"Role '{user.role.name}' lacks permission "
                    f"'{catalog_spec.required_permission.value}' for tool '{tool_name}'."
                ),
                threat_id=ThreatID.T05_PRIVILEGE_ESCALATION,
            )

        # Chốt 4: Xác định xem có phải tạm dừng chờ Human-in-the-Loop Approval không (T07)
        need_approval = requires_human_approval(effective_risk)
        return ToolAuthzDecision(
            allowed=True,
            requires_approval=need_approval,
            effective_risk_level=effective_risk,
            reason="Tool allowlist and RBAC checks passed.",
            threat_id=None,
        )
