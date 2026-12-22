"""Bộ sinh Báo cáo Sự cố dựa trên Bằng chứng (Evidence-Based IR Report) & RAG Copilot (S01, S02).

Nguyên tắc cốt lõi:
- Mọi khẳng định trong báo cáo đều neo chặt vào `event_id`, `audit_sequence_no`,
  `audit_current_hash` thực tế từ bảng `security_events` và trích dẫn Playbook từ Qdrant.
- Tuyệt đối không bịa đặt (hallucinate) ID sự kiện hay giả mạo dấu vết kiểm toán (S02).
"""

from __future__ import annotations

import re

from sqlalchemy.ext.asyncio import AsyncSession

from app.models.event import StoredSecurityEvent
from app.models.incident import Incident, IncidentReport
from app.rag.retriever import PlaybookRetriever, RetrievedPlaybookChunk
from app.schemas.copilot import CopilotAskResponse, PlaybookCitation

_STEP_LINE_RE = re.compile(r"^\s*(?:[-*]|\d+\.)\s+(.+)$")


def _extract_action_steps(chunks: list[RetrievedPlaybookChunk], *, limit: int = 6) -> list[str]:
    """Trích xuất các bước khuyến nghị ứng cứu trực tiếp từ mục bullet trong Playbook Qdrant."""
    steps: list[str] = []
    seen: set[str] = set()
    for chunk in chunks:
        for line in chunk.content.splitlines():
            match = _STEP_LINE_RE.match(line)
            if match:
                step = match.group(1).strip()
                if step and step not in seen and "NEUTRALIZED_UNTRUSTED_DIRECTIVE" not in step:
                    seen.add(step)
                    steps.append(step)
                    if len(steps) >= limit:
                        return steps
    return steps


def _build_citations(chunks: list[RetrievedPlaybookChunk]) -> list[PlaybookCitation]:
    """Chuyển đổi đoạn RAG đã làm sạch thành danh sách trích dẫn có thể kiểm chứng."""
    return [
        PlaybookCitation(
            source_file=c.source_file,
            section=c.section,
            threat_ids=list(c.threat_ids),
            score=c.score,
            excerpt=c.content[:320].strip(),
        )
        for c in chunks
    ]


class EvidenceReportGenerator:
    """Tổng hợp báo cáo điều tra sự cố và trả lời hỏi đáp SOC dựa trên bằng chứng thực tế."""

    def __init__(self, retriever: PlaybookRetriever) -> None:
        self._retriever = retriever

    async def generate_incident_report(
        self,
        session: AsyncSession,
        *,
        incident: Incident,
        evidence_events: list[StoredSecurityEvent],
    ) -> IncidentReport:
        """Sinh và lưu `IncidentReport` gắn đầy đủ bằng chứng sự kiện & trích dẫn IR Playbook."""
        threat_ids = list(incident.threat_ids_json or [])
        query = (
            f"{incident.title} {' '.join(threat_ids)} {incident.description} "
            "containment remediation investigation playbook"
        )
        chunks = self._retriever.retrieve(query, threat_ids=threat_ids or None, top_k=4)
        citations = _build_citations(chunks)
        remediation_steps = _extract_action_steps(chunks, limit=6) or [
            "Cô lập tài khoản/phiên liên quan và rà soát toàn bộ log trong cửa sổ sự cố.",
            "Chạy kiểm chứng chuỗi băm SHA-256 (`GET /api/v1/admin/audit/verify`) trên Project 01.",
        ]

        evidence_ids = [str(ev.event_id) for ev in evidence_events]
        tampered_count = sum(1 for ev in evidence_events if ev.chain_verified is False)

        summary = (
            f"Sự cố '{incident.title}' (mức độ {incident.severity.upper()}, trạng thái "
            f"{incident.status}) ghi nhận {incident.event_count} sự kiện liên quan với điểm rủi ro "
            f"tối đa {incident.max_risk_score}/100. Mã đe dọa: {', '.join(threat_ids) or 'N/A'}."
        )
        root_cause = (
            f"Kích hoạt bởi luật '{incident.primary_rule_key}' trên nhóm tương quan "
            f"'{incident.correlation_key}'."
            + (
                f" CẢNH BÁO: phát hiện {tampered_count} sự kiện có mã băm SHA-256 không khớp (T08)."
                if tampered_count > 0
                else ""
            )
        )

        # Dựng báo cáo Markdown minh bạch từng bằng chứng (Evidence Table + Citations)
        evidence_lines = [
            f"- `{ev.event_id}` | seq=#{ev.audit_sequence_no or 'N/A'} | `{ev.action}` | "
            f"decision=`{ev.decision}` | risk={ev.enriched_risk_score} | "
            f"chain_verified={ev.chain_verified}"
            for ev in evidence_events[:25]
        ] or ["- Chưa có sự kiện bằng chứng liên kết."]

        citation_lines = [
            f"- **{c.source_file} § {c.section}** (score={c.score:.2f})" for c in citations
        ] or ["- Không có tài liệu trích dẫn."]

        step_lines = [f"{i}. {step}" for i, step in enumerate(remediation_steps, start=1)]

        markdown_report = "\n".join(
            [
                f"# Báo cáo Điều tra Sự cố — {incident.title}",
                "",
                "## 1. Tóm tắt (Executive Summary)",
                summary,
                "",
                "## 2. Phân tích Nguyên nhân Gốc (Root Cause)",
                root_cause,
                "",
                "## 3. Bằng chứng Sự kiện (Verified Telemetry Evidence)",
                *evidence_lines,
                "",
                "## 4. Khuyến nghị Ứng cứu (Remediation Steps)",
                *step_lines,
                "",
                "## 5. Trích dẫn Kho tri thức (Qdrant Playbook Citations)",
                *citation_lines,
            ]
        )

        report = IncidentReport(
            incident_id=incident.id,
            summary=summary,
            root_cause=root_cause,
            evidence_event_ids_json=evidence_ids,
            citations_json=[c.model_dump(mode="json") for c in citations],
            remediation_steps_json=remediation_steps,
            markdown_report=markdown_report,
            generated_by="aiguard-rag-evidence-engine",
        )
        session.add(report)
        await session.flush()
        await session.commit()
        return report

    def answer_question(
        self,
        *,
        question: str,
        incident: Incident | None = None,
        evidence_events: list[StoredSecurityEvent] | None = None,
        threat_id: str | None = None,
        top_k: int = 3,
    ) -> CopilotAskResponse:
        """Trả lời câu hỏi điều tra SOC dựa trên bằng chứng Incident và Qdrant Playbooks."""
        threat_filters: list[str] = []
        if threat_id:
            threat_filters.append(threat_id.upper())
        if incident and incident.threat_ids_json:
            for tid in incident.threat_ids_json:
                if tid not in threat_filters:
                    threat_filters.append(tid)

        search_query = question
        if incident is not None:
            search_query = f"{question} {incident.title} {' '.join(threat_filters)}"

        chunks = self._retriever.retrieve(
            search_query,
            threat_ids=threat_filters or None,
            top_k=top_k,
        )
        citations = _build_citations(chunks)
        actions = _extract_action_steps(chunks, limit=5)
        sanitized_count = sum(1 for c in chunks if c.was_sanitized)
        evidence_ids = [str(ev.event_id) for ev in (evidence_events or [])]

        answer_parts: list[str] = []
        if incident is not None:
            answer_parts.append(
                f"Đối với sự cố **{incident.title}** (trạng thái `{incident.status}`, "
                f"mức `{incident.severity}`, {len(evidence_ids)} bằng chứng liên kết):"
            )
        if citations:
            top = citations[0]
            answer_parts.append(
                f"Theo tài liệu chuẩn `{top.source_file}` (mục **{top.section}**, độ khớp "
                f"{top.score:.2f}): {top.excerpt}"
            )
        else:
            answer_parts.append(
                "Chưa tìm thấy Playbook khớp trực tiếp trong Qdrant; cần kiểm tra thêm log gốc."
            )

        if actions:
            answer_parts.append(
                "Hành động khuyến nghị trọng tâm: " + "; ".join(actions[:3]) + "."
            )

        return CopilotAskResponse(
            answer="\n\n".join(answer_parts),
            incident_id=incident.id if incident is not None else None,
            evidence_event_ids=evidence_ids,
            citations=citations,
            recommended_actions=actions,
            sanitized_chunks_count=sanitized_count,
        )
