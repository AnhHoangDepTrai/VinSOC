"""Sandboxed Read-Only Database Query Tool (High-Risk — HITL Approval & SQLi Defense).

Các lớp phòng thủ đa tầng:
1. Bọc ngoài bằng `@require_tool_auth(risk_level="high", tool_name="db_query")`:
   - BẮT BUỘC vượt qua RBAC + Allowlist (T06) VÀ có `approval_id` hợp lệ đã được người khác ký
     duyệt, khớp `arguments_hash` (chống TOCTOU) và chưa tiêu thụ (chống Replay — T07).
2. **Strict Read-Only SQL Validator**:
   - Chỉ chấp nhận duy nhất 1 câu `SELECT` (chặn stacked query `;`, comment `--` / `/*`).
   - Chặn toàn bộ từ khóa ghi/DDL/quản trị (`INSERT`, `UPDATE`, `DELETE`, `DROP`, `ALTER`,
     `PRAGMA`, `ATTACH`, `COPY`, `GRANT`, `EXEC`, ...).
   - **Table Allowlist + Sensitive Table Denylist**: Cấm tuyệt đối truy vấn bảng nội bộ bảo mật
     (`users`, `roles`, `audit_logs`, `audit_export_outbox`, `tool_approvals`, `pg_catalog`,
     `information_schema`, `sqlite_master`). Mọi bảng sau `FROM`/`JOIN` phải nằm trong allowlist.
3. **Runtime Isolation & PII Output Protection**:
   - Trên PostgreSQL: cưỡng chế `SET LOCAL TRANSACTION READ ONLY` + `statement_timeout`.
   - Giới hạn cứng tối đa `50` dòng kết quả và che PII bằng `PIIMasker` trước khi trả về LLM.
"""

from __future__ import annotations

import json
import re

from pydantic_ai import RunContext
from security_event import ThreatID
from sqlalchemy import text

from app.models.approval import ToolRiskLevel
from app.security.pii_masking import PIIMasker
from app.tools.sandbox import (
    ToolExecutionDeps,
    ToolSandboxViolationError,
    extract_tool_deps,
    require_tool_auth,
)

MAX_SQL_LENGTH = 2000
MAX_RESULT_ROWS = 50

# Danh sách bảng nghiệp vụ chỉ-đọc mặc định cho phép Agent truy vấn (Default-Deny)
DEFAULT_ALLOWED_SQL_TABLES = frozenset(
    {
        "security_incidents_view",
        "knowledge_articles",
        "public_reports",
    }
)

# Danh sách bảng hệ thống/bảo mật TUYỆT ĐỐI CẤM truy vấn trong mọi trường hợp
FORBIDDEN_SQL_TABLES = frozenset(
    {
        "users",
        "roles",
        "chat_sessions",
        "audit_logs",
        "audit_export_outbox",
        "tool_approvals",
        "alembic_version",
        "pg_catalog",
        "pg_tables",
        "pg_user",
        "pg_shadow",
        "information_schema",
        "sqlite_master",
        "sqlite_schema",
        "sqlite_temp_master",
    }
)

_FORBIDDEN_SQL_KEYWORDS_RE = re.compile(
    r"\b(?:INSERT|UPDATE|DELETE|DROP|ALTER|TRUNCATE|CREATE|REPLACE|MERGE|"
    r"GRANT|REVOKE|PRAGMA|ATTACH|DETACH|COPY|EXECUTE|EXEC|CALL|VACUUM|"
    r"INTO\s+OUTFILE|LOAD_FILE|PG_SLEEP|PG_READ_FILE)\b",
    re.IGNORECASE,
)
_SQL_COMMENT_RE = re.compile(r"(?:--|/\*|\*/)")
_TABLE_REF_RE = re.compile(
    r"\b(?:FROM|JOIN)\s+([`\"'\[\]a-zA-Z0-9_.]+)",
    re.IGNORECASE,
)


def _normalize_table_identifier(raw_ident: str) -> tuple[str, str]:
    """Chuẩn hóa định danh bảng (gỡ dấu quote và tách schema.table nếu có)."""
    cleaned = raw_ident.strip().strip('"`\'[]')
    lowered = cleaned.lower()
    if "." in lowered:
        schema_part, table_part = lowered.split(".", 1)
        return schema_part.strip('"`\'[]'), table_part.strip('"`\'[]')
    return "", lowered


def validate_readonly_select_sql(
    sql_query: str,
    *,
    allowed_tables: frozenset[str] = DEFAULT_ALLOWED_SQL_TABLES,
) -> str:
    """Kiểm định nghiêm ngặt câu lệnh SQL chỉ đọc trước khi gửi xuống cơ sở dữ liệu.

    Returns:
        Câu lệnh SQL đã được cắt bỏ dấu `;` cuối cùng và đảm bảo an toàn chỉ-đọc.
    """
    if not sql_query or not sql_query.strip():
        raise ToolSandboxViolationError(
            "SQL query must not be empty.",
            tool_name="db_query",
            threat_id=ThreatID.T06_UNAUTHORIZED_TOOL_EXECUTION,
        )

    trimmed = sql_query.strip()
    if len(trimmed) > MAX_SQL_LENGTH:
        raise ToolSandboxViolationError(
            f"SQL query exceeds maximum allowed length ({MAX_SQL_LENGTH} characters).",
            tool_name="db_query",
            threat_id=ThreatID.T06_UNAUTHORIZED_TOOL_EXECUTION,
        )

    # Chặn comment SQL (thường dùng để cắt đuôi mệnh đề kiểm soát trong SQL Injection)
    if _SQL_COMMENT_RE.search(trimmed):
        raise ToolSandboxViolationError(
            "SQL comments ('--' or '/* */') are forbidden in sandboxed db_query.",
            tool_name="db_query",
            threat_id=ThreatID.T06_UNAUTHORIZED_TOOL_EXECUTION,
        )

    # Cho phép tối đa 1 dấu ';' ở cuối câu; bất kỳ dấu ';' nào ở giữa đều là stacked query -> chặn
    if trimmed.endswith(";"):
        trimmed = trimmed[:-1].strip()
    if ";" in trimmed:
        raise ToolSandboxViolationError(
            "Stacked SQL queries (multiple statements separated by ';') are forbidden.",
            tool_name="db_query",
            threat_id=ThreatID.T06_UNAUTHORIZED_TOOL_EXECUTION,
        )

    # Chỉ chấp nhận truy vấn bắt đầu trực tiếp bằng SELECT
    if not re.match(r"^SELECT\s+", trimmed, re.IGNORECASE):
        raise ToolSandboxViolationError(
            "Only single read-only SELECT statements are permitted in db_query.",
            tool_name="db_query",
            threat_id=ThreatID.T06_UNAUTHORIZED_TOOL_EXECUTION,
        )

    if _FORBIDDEN_SQL_KEYWORDS_RE.search(trimmed):
        raise ToolSandboxViolationError(
            "Mutating, DDL, or administrative SQL keywords are strictly forbidden.",
            tool_name="db_query",
            threat_id=ThreatID.T06_UNAUTHORIZED_TOOL_EXECUTION,
        )

    # Kiểm tra mọi bảng xuất hiện sau FROM / JOIN theo cơ chế Denylist + Allowlist
    table_matches = _TABLE_REF_RE.findall(trimmed)
    if not table_matches:
        raise ToolSandboxViolationError(
            "SELECT statement must explicitly reference an allowlisted table.",
            tool_name="db_query",
            threat_id=ThreatID.T06_UNAUTHORIZED_TOOL_EXECUTION,
        )

    effective_allowed = {t.lower() for t in allowed_tables} - FORBIDDEN_SQL_TABLES
    for raw_ident in table_matches:
        schema_name, table_name = _normalize_table_identifier(raw_ident)
        if schema_name in FORBIDDEN_SQL_TABLES or table_name in FORBIDDEN_SQL_TABLES:
            raise ToolSandboxViolationError(
                f"Access to restricted security/system table '{raw_ident}' is forbidden.",
                tool_name="db_query",
                threat_id=ThreatID.T04_SENSITIVE_DATA_EXPOSURE,
            )
        if table_name not in effective_allowed:
            raise ToolSandboxViolationError(
                f"Table '{raw_ident}' is not in the db_query allowlist.",
                tool_name="db_query",
                threat_id=ThreatID.T06_UNAUTHORIZED_TOOL_EXECUTION,
            )

    return trimmed


@require_tool_auth(risk_level=ToolRiskLevel.HIGH, tool_name="db_query")
async def execute_safe_db_query(ctx: RunContext[ToolExecutionDeps], sql_query: str) -> str:
    """Thực thi truy vấn SELECT chỉ-đọc sau khi đã vượt qua HITL Approval và SQL Validator."""
    deps: ToolExecutionDeps = extract_tool_deps(ctx)
    allowed_tables = DEFAULT_ALLOWED_SQL_TABLES | deps.extra_allowed_sql_tables
    validated_sql = validate_readonly_select_sql(sql_query, allowed_tables=allowed_tables)

    dialect = deps.db_session.bind.dialect.name if deps.db_session.bind is not None else ""

    # Thực thi trong savepoint cô lập để cấu hình READ ONLY & timeout không ảnh hưởng session chính
    async with deps.db_session.begin_nested():
        if dialect == "postgresql":
            await deps.db_session.execute(text("SET LOCAL TRANSACTION READ ONLY"))
            await deps.db_session.execute(
                text("SET LOCAL statement_timeout = :timeout_ms"),
                {"timeout_ms": deps.settings.db_query_statement_timeout_ms},
            )

        # `validated_sql` đã đi qua kiểm định chặt SELECT-only + Allowlist bảng (không nhận DML/DDL)
        result = await deps.db_session.execute(text(validated_sql))
        columns = list(result.keys())
        fetched = result.fetchmany(MAX_RESULT_ROWS)

    rows_as_dicts = [dict(zip(columns, row, strict=False)) for row in fetched]
    serialized = json.dumps(
        {
            "row_count": len(rows_as_dicts),
            "truncated": len(rows_as_dicts) == MAX_RESULT_ROWS,
            "rows": rows_as_dicts,
        },
        ensure_ascii=False,
        default=str,
    )

    # Che toàn bộ PII/Secrets vô tình có trong dữ liệu bảng trước khi đưa vào context LLM (T04)
    masker = PIIMasker()
    masked = masker.mask_text(serialized, vault=deps.pii_vault)
    return masked.masked_text
