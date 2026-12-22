"""Pydantic Schemas cho RAG Investigation Copilot & Evidence-Based Incident Reports (A06, S02)."""

from __future__ import annotations

from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class PlaybookCitation(BaseModel):
    """Trích dẫn nguồn tài liệu từ Qdrant Knowledge Base đi kèm điểm tương đồng Cosine."""

    source_file: str
    section: str
    threat_ids: list[str] = Field(default_factory=list)
    score: float = Field(..., ge=0.0, le=1.0)
    excerpt: str


class CopilotAskRequest(BaseModel):
    """Câu hỏi điều tra gửi tới RAG Copilot (`extra='forbid'`)."""

    model_config = ConfigDict(extra="forbid")

    question: str = Field(..., min_length=3, max_length=2000)
    incident_id: UUID | None = None
    threat_id: str | None = Field(default=None, max_length=16)
    top_k: int = Field(default=3, ge=1, le=8)


class CopilotAskResponse(BaseModel):
    """Câu trả lời dựa trên bằng chứng và trích dẫn Playbook (không bịa chứng cứ — S02)."""

    answer: str
    incident_id: UUID | None = None
    evidence_event_ids: list[str] = Field(default_factory=list)
    citations: list[PlaybookCitation] = Field(default_factory=list)
    recommended_actions: list[str] = Field(default_factory=list)
    sanitized_chunks_count: int = Field(default=0, ge=0)


class IncidentReportRead(BaseModel):
    """Báo cáo điều tra sự cố dựa trên bằng chứng lưu trong DB."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    incident_id: UUID
    summary: str
    root_cause: str
    evidence_event_ids_json: list[str]
    citations_json: list[dict[str, object]]
    remediation_steps_json: list[str]
    markdown_report: str
    generated_by: str
    created_at: datetime
