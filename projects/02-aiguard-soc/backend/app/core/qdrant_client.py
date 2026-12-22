"""Khởi tạo Qdrant Client (chế độ Memory / Remote) & bộ nhúng vector xác định (Deterministic).

Why:
- Cho phép hệ thống RAG của AIGuard SOC chạy thực trên `qdrant-client` (Cosine similarity +
  metadata filter theo `threat_id`) ngay cả khi dev/test offline không cần gọi API embedding ngoài.
- Khi triển khai Docker Compose với Qdrant container (`QDRANT_MODE=remote`), tự động chuyển sang
  kết nối Qdrant HTTP/gRPC thực mà không cần đổi bất kỳ dòng code nghiệp vụ nào.
"""

from __future__ import annotations

import hashlib
import math
import re

from qdrant_client import QdrantClient

from app.core.config import SOCSettings, get_soc_settings

_TOKEN_RE = re.compile(r"[a-zA-Z0-9_À-ỹ]{2,}")


def create_qdrant_client(settings: SOCSettings | None = None) -> QdrantClient:
    """Tạo QdrantClient ở chế độ `:memory:` (dev/test) hoặc kết nối Qdrant server thực."""
    cfg = settings or get_soc_settings()
    if cfg.qdrant_mode == "remote":
        return QdrantClient(
            url=cfg.qdrant_url,
            api_key=cfg.qdrant_api_key or None,
            timeout=5.0,
        )
    return QdrantClient(":memory:")


def compute_deterministic_embedding(text: str, *, dim: int = 384) -> list[float]:
    """Biến đổi văn bản thành vector chuẩn hóa L2 kích thước `dim` (feature hashing + bigrams).

    Why:
        Dùng BLAKE2b băm ổn định từng từ đơn (unigram) và cặp từ (bigram) vào không gian vector
        `dim` chiều rồi chuẩn hóa L2 -> tương đồng Cosine nắm bắt tốt cả mã đe dọa (`T01`..`T08`),
        thuật ngữ kỹ thuật (`TOCTOU`, `OWASP`, `hash chain`) lẫn câu hỏi tiếng Việt/Anh.
    """
    vec = [0.0] * dim
    tokens = [t.lower() for t in _TOKEN_RE.findall(text)]
    if not tokens:
        return vec

    features: list[tuple[str, float]] = [(tok, 1.0) for tok in tokens]
    # Tăng trọng số cho mã ThreatID (T01..T08) và cụm 2 từ liên tiếp (bigram) để truy xuất chính xác
    for tok in tokens:
        if len(tok) == 3 and tok.startswith("t") and tok[1:].isdigit():
            features.append((f"threat:{tok}", 2.5))
    for i in range(len(tokens) - 1):
        features.append((f"{tokens[i]}_{tokens[i + 1]}", 1.3))

    for feat, weight in features:
        digest = hashlib.blake2b(feat.encode("utf-8"), digest_size=8).digest()
        raw_int = int.from_bytes(digest, "big")
        bucket = raw_int % dim
        sign = 1.0 if ((raw_int >> 63) & 1) == 0 else -1.0
        vec[bucket] += sign * weight

    norm = math.sqrt(sum(v * v for v in vec))
    if norm > 0.0:
        return [v / norm for v in vec]
    return vec
