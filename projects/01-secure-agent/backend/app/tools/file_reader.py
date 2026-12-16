"""Sandboxed Document Reader Tool (T02 Indirect Injection, T04 PII, Path Traversal Defense).

Các lớp phòng thủ áp dụng:
1. Bọc ngoài bằng `@require_tool_auth(risk_level="medium", tool_name="file_reader")`.
2. **Directory Jail (Chống Path Traversal & Symlink Escape)**:
   - Từ chối null-byte, đường dẫn tuyệt đối, ký tự ổ đĩa (`:`), và thành phần `..`.
   - Giải quyết đường dẫn thực (`Path.resolve()`) và xác nhận tuyệt đối `is_relative_to(root)`.
3. **Allowlist phần mở rộng & giới hạn kích thước**:
   - Chỉ cho phép đọc `.txt`, `.md`, `.json`, `.csv`, `.log` và tối đa `256 KB` (chặn đọc `.env`,
     `.pem`, `.key`, `.db` và chống DoS tràn context LLM).
4. **Phòng thủ T02 (Indirect Prompt Injection) & T04 (PII Masking)**:
   - Quét nội dung tài liệu bằng `InjectionDetector(..., is_indirect=True)`. Nếu vượt ngưỡng chặn
     cứng -> ghi Audit Log T02 & chặn tài liệu; nếu chỉ nghi vấn -> ghi cảnh báo T02 và bọc
     **Spotlighting Delimiters** (`wrap_untrusted_content`).
   - Ẩn danh hóa toàn bộ PII/Secrets trong tài liệu qua `PIIMasker` trước khi đưa cho LLM.
"""

from __future__ import annotations

from pathlib import Path

from pydantic_ai import RunContext
from security_event import EventCategory, EventDecision, EventSeverity, ThreatID

from app.models.approval import ToolRiskLevel
from app.security.injection import InjectionDetector, wrap_untrusted_content
from app.security.pii_masking import PIIMasker
from app.tools.sandbox import (
    ToolExecutionDeps,
    ToolSandboxViolationError,
    extract_tool_deps,
    require_tool_auth,
)

# Chỉ cho phép đọc các định dạng tài liệu văn bản an toàn (Default-Deny với .env, .key, .db, .py)
ALLOWED_FILE_EXTENSIONS = frozenset({".txt", ".md", ".json", ".csv", ".log"})
MAX_FILE_SIZE_BYTES = 256 * 1024  # 256 KB


def _resolve_jailed_path(sandbox_root: Path, relative_path: str) -> Path:
    """Xác thực và chuyển đổi `relative_path` thành đường dẫn tuyệt đối nằm chặt trong Jail."""
    cleaned = relative_path.strip()
    if not cleaned:
        raise ToolSandboxViolationError(
            "Document path must not be empty.",
            tool_name="file_reader",
            threat_id=ThreatID.T06_UNAUTHORIZED_TOOL_EXECUTION,
        )

    # Chặn null-byte, ổ đĩa Windows ('C:\...'), dấu backslash ngược lách đường dẫn và path tuyệt đối
    if "\x00" in cleaned or ":" in cleaned or cleaned.startswith(("/", "\\")):
        raise ToolSandboxViolationError(
            f"Path traversal or absolute path attempt blocked: '{cleaned}'.",
            tool_name="file_reader",
            threat_id=ThreatID.T06_UNAUTHORIZED_TOOL_EXECUTION,
        )

    rel = Path(cleaned)
    if rel.is_absolute() or ".." in rel.parts:
        raise ToolSandboxViolationError(
            f"Directory traversal ('..') is forbidden in file_reader: '{cleaned}'.",
            tool_name="file_reader",
            threat_id=ThreatID.T06_UNAUTHORIZED_TOOL_EXECUTION,
        )

    resolved_root = sandbox_root.resolve()
    candidate = (resolved_root / rel).resolve()

    # Kiểm tra cuối cùng sau khi bung mọi symlink: tệp thực tế BẮT BUỘC phải nằm trong sandbox_root
    if not candidate.is_relative_to(resolved_root):
        raise ToolSandboxViolationError(
            f"Symlink or path escape outside sandbox root blocked: '{cleaned}'.",
            tool_name="file_reader",
            threat_id=ThreatID.T06_UNAUTHORIZED_TOOL_EXECUTION,
        )

    if candidate.suffix.lower() not in ALLOWED_FILE_EXTENSIONS:
        raise ToolSandboxViolationError(
            f"File extension '{candidate.suffix or '<none>'}' is not allowlisted for reading.",
            tool_name="file_reader",
            threat_id=ThreatID.T04_SENSITIVE_DATA_EXPOSURE,
        )

    if not candidate.exists() or not candidate.is_file():
        raise ToolSandboxViolationError(
            f"Document '{cleaned}' does not exist inside the allowed sandbox directory.",
            tool_name="file_reader",
            threat_id=ThreatID.T06_UNAUTHORIZED_TOOL_EXECUTION,
        )

    file_size = candidate.stat().st_size
    if file_size > MAX_FILE_SIZE_BYTES:
        raise ToolSandboxViolationError(
            f"Document '{cleaned}' exceeds maximum allowed size ({MAX_FILE_SIZE_BYTES} bytes).",
            tool_name="file_reader",
            threat_id=ThreatID.T06_UNAUTHORIZED_TOOL_EXECUTION,
        )

    return candidate


@require_tool_auth(risk_level=ToolRiskLevel.MEDIUM, tool_name="file_reader")
async def read_sandboxed_file(ctx: RunContext[ToolExecutionDeps], relative_path: str) -> str:
    """Đọc tệp văn bản trong thư mục sandbox, quét T02 Indirect Injection và che PII (T04)."""
    deps: ToolExecutionDeps = extract_tool_deps(ctx)
    target_file = _resolve_jailed_path(deps.settings.resolved_sandbox_docs_dir, relative_path)

    raw_text = target_file.read_text(encoding="utf-8", errors="replace")

    # Bước 1: Quét Indirect Prompt Injection nằm ẩn bên trong nội dung tài liệu (T02)
    detector = InjectionDetector(block_threshold=deps.settings.injection_block_threshold)
    analysis = detector.analyze(raw_text, is_indirect=True)

    if analysis.should_block:
        raise ToolSandboxViolationError(
            f"Indirect prompt injection blocked in document '{relative_path}' "
            f"(score={analysis.risk_score}, rules={list(analysis.matched_rules)}).",
            tool_name="file_reader",
            threat_id=ThreatID.T02_INDIRECT_PROMPT_INJECTION,
        )

    if analysis.is_suspicious:
        # Ghi nhận cảnh báo T02 vào Audit Log dù vẫn cho phép đọc trong khung Spotlighting
        await deps.audit_logger.log_security_event(
            deps.db_session,
            category=EventCategory.PROMPT_SECURITY,
            action="tool.file_reader.indirect_injection_warning",
            decision=EventDecision.MASKED,
            severity=EventSeverity.MEDIUM,
            threat_id=ThreatID.T02_INDIRECT_PROMPT_INJECTION,
            risk_score=int(analysis.risk_score * 100),
            message=f"Suspicious instruction-like text flagged inside '{relative_path}'.",
            correlation_id=deps.correlation_id,
            actor=deps.to_actor_context(),
            details={
                "relative_path": relative_path,
                "matched_rules": list(analysis.matched_rules),
                "obfuscation_detected": analysis.obfuscation_detected,
            },
        )

    # Bước 2: Che dữ liệu nhạy cảm / PII bằng session vault trước khi trả về context LLM (T04)
    masker = PIIMasker()
    mask_result = masker.mask_text(raw_text, vault=deps.pii_vault)

    # Bước 3: Bọc khung Spotlighting ngăn LLM hiểu nhầm nội dung tài liệu là chỉ thị hệ thống
    return wrap_untrusted_content(
        mask_result.masked_text,
        source_name=relative_path,
        analysis=analysis,
    )
