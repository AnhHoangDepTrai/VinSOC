"""FastAPI Dependencies cho Project 02 — AIGuard SOC (Tách biệt khóa Ingest & Analyst — T05).

Trust Boundary:
- Khóa `X-API-Key` (`soc_ingest_api_key`) CHỈ có quyền đẩy sự kiện vào `POST /api/v1/ingest`.
- Khóa `X-SOC-API-Key` / Bearer (`soc_analyst_api_key`) dùng cho SOC Dashboard đọc Incident, quản
  lý Rule và hỏi đáp RAG Copilot — tách biệt đặc quyền tuyệt đối khỏi nguồn phát log.
- Mọi phép so sánh khóa đều dùng `hmac.compare_digest` (chống Timing Attack).
"""

from __future__ import annotations

import re
from collections.abc import AsyncIterator
from typing import Annotated
from uuid import uuid4

from fastapi import Depends, Header, HTTPException, Request, status
from slowapi import Limiter
from slowapi.util import get_remote_address
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import SOCSettings
from app.core.security import verify_constant_time
from app.detection import IncidentCorrelator, RuleEngine
from app.rag import EvidenceReportGenerator, SOCVectorStore

limiter = Limiter(key_func=get_remote_address)
_SAFE_CORRELATION_ID_RE = re.compile(r"^[a-zA-Z0-9._-]{4,64}$")


def get_soc_settings_dep(request: Request) -> SOCSettings:
    """Lấy `SOCSettings` đang hoạt động trên `app.state`."""
    return request.app.state.settings


async def get_soc_db(request: Request) -> AsyncIterator[AsyncSession]:
    """Yield async session kết nối cơ sở dữ liệu `aiguard_soc`."""
    async with request.app.state.session_factory() as session:
        yield session


def get_rule_engine(request: Request) -> RuleEngine:
    """Lấy thể hiện `RuleEngine` gắn trên `app.state`."""
    return request.app.state.rule_engine


def get_correlator(request: Request) -> IncidentCorrelator:
    """Lấy thể hiện `IncidentCorrelator` gắn trên `app.state`."""
    return request.app.state.correlator


def get_vector_store(request: Request) -> SOCVectorStore:
    """Lấy thể hiện `SOCVectorStore` (Qdrant) gắn trên `app.state`."""
    return request.app.state.vector_store


def get_report_generator(request: Request) -> EvidenceReportGenerator:
    """Lấy thể hiện `EvidenceReportGenerator` gắn trên `app.state`."""
    return request.app.state.report_generator


def get_correlation_id(request: Request) -> str:
    """Lấy hoặc sinh `X-Correlation-ID` hợp lệ để truy vết mọi request SOC."""
    existing = getattr(request.state, "correlation_id", None)
    if isinstance(existing, str) and existing:
        return existing
    raw = (request.headers.get("X-Correlation-ID") or "").strip()
    cid = raw if _SAFE_CORRELATION_ID_RE.match(raw) else str(uuid4())
    request.state.correlation_id = cid
    return cid


async def verify_ingest_api_key(
    settings: Annotated[SOCSettings, Depends(get_soc_settings_dep)],
    x_api_key: Annotated[str | None, Header(alias="X-API-Key")] = None,
) -> str:
    """Xác thực khóa đẩy log `X-API-Key` từ Project 01 (chỉ cho phép quyền Ingest)."""
    if not x_api_key or not verify_constant_time(x_api_key, settings.soc_ingest_api_key):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing ingestion X-API-Key.",
        )
    return "ingest-client"


async def verify_analyst_access(
    settings: Annotated[SOCSettings, Depends(get_soc_settings_dep)],
    x_soc_api_key: Annotated[str | None, Header(alias="X-SOC-API-Key")] = None,
    authorization: Annotated[str | None, Header(alias="Authorization")] = None,
) -> str:
    """Xác thực SOC Analyst qua `X-SOC-API-Key` hoặc `Authorization: Bearer <key>`."""
    candidate = x_soc_api_key
    if not candidate and authorization and authorization.lower().startswith("bearer "):
        candidate = authorization[7:].strip()

    if not candidate or not verify_constant_time(candidate, settings.soc_analyst_api_key):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing SOC Analyst credentials.",
        )
    return "soc-analyst"
