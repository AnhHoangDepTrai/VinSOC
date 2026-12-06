"""Sandboxed agent tools and `@require_tool_auth` security boundary exports."""

from app.tools.db_query import (
    DEFAULT_ALLOWED_SQL_TABLES,
    FORBIDDEN_SQL_TABLES,
    execute_safe_db_query,
    validate_readonly_select_sql,
)
from app.tools.file_reader import (
    ALLOWED_FILE_EXTENSIONS,
    read_sandboxed_file,
)
from app.tools.sandbox import (
    ToolApprovalRequiredError,
    ToolAuthorizationError,
    ToolExecutionDeps,
    ToolSandboxViolationError,
    ToolSecurityError,
    extract_tool_deps,
    require_tool_auth,
)

__all__ = [
    "ALLOWED_FILE_EXTENSIONS",
    "DEFAULT_ALLOWED_SQL_TABLES",
    "FORBIDDEN_SQL_TABLES",
    "ToolApprovalRequiredError",
    "ToolAuthorizationError",
    "ToolExecutionDeps",
    "ToolSandboxViolationError",
    "ToolSecurityError",
    "execute_safe_db_query",
    "extract_tool_deps",
    "read_sandboxed_file",
    "require_tool_auth",
    "validate_readonly_select_sql",
]
