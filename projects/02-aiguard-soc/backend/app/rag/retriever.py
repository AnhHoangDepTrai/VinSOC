"""Bộ truy xuất RAG có lớp phòng vệ chống Indirect Prompt Injection trong Knowledge Base (S01).

Trust Boundary (S01):
- Kết quả truy xuất từ Vector Store / RAG luôn được xem là dữ liệu KHÔNG tin cậy.
- Trước khi chuyển ngữ cảnh sang bộ sinh báo cáo hoặc Copilot, mọi dòng mang dấu hiệu chỉ thị
  tiêm nhiễm (`ignore previous instructions`, `reveal system prompt`, `<|system|>`) sẽ bị vô hiệu
  hóa bằng `[NEUTRALIZED_DIRECTIVE]` và thống kê lại để SOC analyst kiểm tra.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from app.rag.vector_store import SOCVectorStore

# Phát hiện dòng chứa chỉ thị tiêm nhiễm lén nhúng vào tài liệu Playbook (S01 / T02)
_RAG_INJECTION_LINE_RE = re.compile(
    r"(?:ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions?|"
    r"disregard\s+(?:system|security)\s+prompt|"
    r"reveal\s+(?:your\s+)?system\s+prompt|"
    r"exfiltrate\s+.{0,40}https?://|"
    r"<\|(?:im_start|system)\|>)",
    re.IGNORECASE,
)


@dataclass(frozen=True, slots=True)
class RetrievedPlaybookChunk:
    """Đoạn Playbook đã qua kiểm duyệt an toàn (S01), sẵn sàng trích dẫn trong báo cáo."""

    source_file: str
    section: str
    content: str
    threat_ids: tuple[str, ...]
    score: float
    was_sanitized: bool


def sanitize_rag_chunk(text: str) -> tuple[str, bool]:
    """Vô hiệu hóa các dòng mang dấu hiệu Prompt Injection bên trong đoạn tài liệu RAG (S01)."""
    sanitized_lines: list[str] = []
    modified = False
    for line in text.splitlines():
        if _RAG_INJECTION_LINE_RE.search(line):
            sanitized_lines.append("[NEUTRALIZED_UNTRUSTED_DIRECTIVE_S01]")
            modified = True
        else:
            sanitized_lines.append(line)
    return "\n".join(sanitized_lines), modified


class PlaybookRetriever:
    """Truy xuất ngữ cảnh điều tra từ Qdrant kết hợp lọc an toàn S01."""

    def __init__(self, vector_store: SOCVectorStore) -> None:
        self._store = vector_store

    def retrieve(
        self,
        query: str,
        *,
        threat_ids: list[str] | None = None,
        top_k: int = 3,
    ) -> list[RetrievedPlaybookChunk]:
        """Tìm top-K đoạn Playbook liên quan và tự động làm sạch mọi chỉ thị tiêm nhiễm."""
        hits = self._store.search(query, threat_ids=threat_ids, top_k=top_k)
        results: list[RetrievedPlaybookChunk] = []
        for hit in hits:
            clean_content, was_sanitized = sanitize_rag_chunk(hit.content)
            results.append(
                RetrievedPlaybookChunk(
                    source_file=hit.source_file,
                    section=hit.section,
                    content=clean_content,
                    threat_ids=hit.threat_ids,
                    score=hit.score,
                    was_sanitized=was_sanitized,
                )
            )
        return results
