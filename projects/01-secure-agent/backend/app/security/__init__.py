"""Security Engine exports (T01 -> T07): Injection, PII, RBAC, Tool Authz & HITL Approvals."""

from app.security.approval_workflow import (
    ApprovalNotFoundError,
    ApprovalSelfReviewError,
    ApprovalVerificationError,
    ApprovalWorkflowError,
    ApprovalWorkflowService,
)
from app.security.injection import (
    UNTRUSTED_DOC_END,
    UNTRUSTED_DOC_START,
    InjectionAnalysisResult,
    InjectionDetector,
    normalize_for_inspection,
    wrap_untrusted_content,
)
from app.security.pii_masking import (
    PIIMasker,
    PIIMaskingResult,
    PIIVault,
)
from app.security.rbac import (
    DEFAULT_ROLE_POLICIES,
    Permission,
    RBACDeniedError,
    RBACEngine,
    RolePolicySpec,
)
from app.security.tool_authz import (
    DEFAULT_TOOL_CATALOG,
    ToolAuthorizer,
    ToolAuthzDecision,
    ToolPolicySpec,
    requires_human_approval,
)

__all__ = [
    "ApprovalNotFoundError",
    "ApprovalSelfReviewError",
    "ApprovalVerificationError",
    "ApprovalWorkflowError",
    "ApprovalWorkflowService",
    "DEFAULT_ROLE_POLICIES",
    "DEFAULT_TOOL_CATALOG",
    "InjectionAnalysisResult",
    "InjectionDetector",
    "PIIMasker",
    "PIIMaskingResult",
    "PIIVault",
    "Permission",
    "RBACDeniedError",
    "RBACEngine",
    "RolePolicySpec",
    "ToolAuthorizer",
    "ToolAuthzDecision",
    "ToolPolicySpec",
    "UNTRUSTED_DOC_END",
    "UNTRUSTED_DOC_START",
    "normalize_for_inspection",
    "requires_human_approval",
    "wrap_untrusted_content",
]
