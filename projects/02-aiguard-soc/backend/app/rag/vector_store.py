"""Qdrant Vector Store quản lý nạp & truy vấn Playbook IR / Threat Intel cho RAG Copilot.

Trust Boundary (S01, A05):
- Dùng UUID5 xác định theo `(source_file, chunk_index)` để nạp lại Knowledge Base an toàn
  (idempotent, không tạo bản ghi trùng trong Qdrant).
- Sử dụng API hiện đại `query_points()` của `qdrant-client >= 1.12` kèm lọc metadata `threat_ids`.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from uuid import NAMESPACE_URL, uuid5

from qdrant_client import QdrantClient
from qdrant_client.models import (
    Distance,
    FieldCondition,
    Filter,
    MatchAny,
    PointStruct,
    VectorParams,
)

from app.core.config import SOCSettings, get_soc_settings
from app.core.qdrant_client import compute_deterministic_embedding, create_qdrant_client

_THREAT_TAG_RE = re.compile(r"\b(T0[1-8])\b")


@dataclass(frozen=True, slots=True)
class VectorSearchHit:
    """Một đoạn tài liệu truy xuất từ Qdrant kèm metadata nguồn và điểm tương đồng."""

    source_file: str
    section: str
    content: str
    threat_ids: tuple[str, ...]
    score: float


def _chunk_markdown_document(source_file: str, raw_text: str) -> list[dict[str, object]]:
    """Chia tài liệu Markdown theo từng mục `## ` giữ nguyên tiêu đề để trích dẫn chính xác."""
    sections = re.split(r"(?m)^##\s+", raw_text)
    chunks: list[dict[str, object]] = []

    for idx, part in enumerate(sections):
        cleaned = part.strip()
        if not cleaned:
            continue
        lines = cleaned.splitlines()
        title = lines[0].lstrip("#").strip() if lines else f"Section {idx}"
        body = "\n".join(lines[1:]).strip() if len(lines) > 1 else cleaned
        if not body:
            continue
        threats = sorted(set(_THREAT_TAG_RE.findall(cleaned)))
        chunks.append(
            {
                "source_file": source_file,
                "section": title[:160],
                "content": body[:2000],
                "threat_ids": threats,
            }
        )
    return chunks


class SOCVectorStore:
    """Lớp bao đóng Qdrant lưu trữ IR Playbooks, OWASP LLM Top 10 và Threat Intel."""

    def __init__(
        self,
        *,
        client: QdrantClient | None = None,
        settings: SOCSettings | None = None,
    ) -> None:
        self._settings = settings or get_soc_settings()
        self._client = client or create_qdrant_client(self._settings)
        self._collection = self._settings.qdrant_collection
        self._dim = self._settings.vector_dimension

    def ensure_collection(self) -> None:
        """Tạo collection Qdrant với thước đo Cosine nếu chưa tồn tại."""
        existing = {c.name for c in self._client.get_collections().collections}
        if self._collection not in existing:
            self._client.create_collection(
                collection_name=self._collection,
                vectors_config=VectorParams(size=self._dim, distance=Distance.COSINE),
            )

    def upsert_document(self, source_file: str, raw_markdown: str) -> int:
        """Chia đoạn, nhúng vector và nạp 1 tài liệu Markdown vào Qdrant (idempotent)."""
        self.ensure_collection()
        chunks = _chunk_markdown_document(source_file, raw_markdown)
        if not chunks:
            return 0

        points: list[PointStruct] = []
        for idx, chunk in enumerate(chunks):
            point_id = str(uuid5(NAMESPACE_URL, f"aiguard-soc:{source_file}:{idx}"))
            text_for_vec = (
                f"{chunk['section']} {' '.join(chunk['threat_ids'])} {chunk['content']}"  # type: ignore[arg-type]
            )
            vector = compute_deterministic_embedding(text_for_vec, dim=self._dim)
            points.append(
                PointStruct(
                    id=point_id,
                    vector=vector,
                    payload=chunk,
                )
            )

        self._client.upsert(collection_name=self._collection, points=points)
        return len(points)

    def index_knowledge_base(self, kb_dir: Path | None = None) -> int:
        """Quét và nạp toàn bộ file `*.md` trong `knowledge_base/` vào Qdrant."""
        self.ensure_collection()
        target_dir = kb_dir or self._settings.resolved_knowledge_base_dir
        if not target_dir.exists() or not target_dir.is_dir():
            return 0

        total_chunks = 0
        for md_file in sorted(target_dir.glob("*.md")):
            raw = md_file.read_text(encoding="utf-8")
            total_chunks += self.upsert_document(md_file.name, raw)
        return total_chunks

    def search(
        self,
        query: str,
        *,
        threat_ids: list[str] | None = None,
        top_k: int = 3,
    ) -> list[VectorSearchHit]:
        """Truy xuất top-K đoạn Playbook gần nhất theo độ tương đồng Cosine (có lọc threat_id)."""
        self.ensure_collection()
        query_vec = compute_deterministic_embedding(query, dim=self._dim)

        query_filter: Filter | None = None
        if threat_ids:
            query_filter = Filter(
                must=[FieldCondition(key="threat_ids", match=MatchAny(any=threat_ids))]
            )

        response = self._client.query_points(
            collection_name=self._collection,
            query=query_vec,
            query_filter=query_filter,
            limit=top_k,
            with_payload=True,
        )

        # Nếu bộ lọc chặt theo threat_id không trả đủ kết quả, truy xuất mở rộng không lọc
        points = list(response.points)
        if not points and query_filter is not None:
            fallback_resp = self._client.query_points(
                collection_name=self._collection,
                query=query_vec,
                limit=top_k,
                with_payload=True,
            )
            points = list(fallback_resp.points)

        hits: list[VectorSearchHit] = []
        for pt in points:
            payload = pt.payload or {}
            raw_score = float(pt.score) if pt.score is not None else 0.0
            clamped_score = round(max(0.0, min(raw_score, 1.0)), 4)
            hits.append(
                VectorSearchHit(
                    source_file=str(payload.get("source_file", "unknown.md")),
                    section=str(payload.get("section", "General")),
                    content=str(payload.get("content", "")),
                    threat_ids=tuple(payload.get("threat_ids") or ()),
                    score=clamped_score,
                )
            )
        return hits
