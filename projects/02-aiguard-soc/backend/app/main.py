"""FastAPI Entrypoint & App Factory cho Project 02 — AIGuard SOC (P03, A01, S10).

Kiến trúc độc lập:
- Kết nối cơ sở dữ liệu `aiguard_soc` và Qdrant Vector Store riêng biệt với Project 01.
- Khởi tạo bảng ORM, nạp YAML Rules Catalog và lập chỉ mục IR Playbooks vào Qdrant trong lifespan.
- Áp dụng đầy đủ OWASP Security Headers, Rate Limiting (`slowapi`) và ẩn stack trace nội bộ (S10).
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import structlog
from fastapi import FastAPI, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from qdrant_client import QdrantClient
from slowapi.errors import RateLimitExceeded
from sqlalchemy.ext.asyncio import AsyncEngine

from app.api.deps import get_correlation_id, limiter
from app.api.v1 import soc_api_v1_router
from app.core.config import SOCSettings, get_soc_settings
from app.core.database import (
    create_soc_engine,
    create_soc_session_factory,
    init_soc_db,
)
from app.detection import IncidentCorrelator, RuleEngine
from app.rag import EvidenceReportGenerator, PlaybookRetriever, SOCVectorStore

logger = structlog.get_logger(__name__)


def create_soc_app(
    *,
    settings: SOCSettings | None = None,
    db_engine: AsyncEngine | None = None,
    qdrant_client: QdrantClient | None = None,
) -> FastAPI:
    """App Factory của AIGuard SOC hỗ trợ chạy production và kiểm thử tích hợp cô lập."""
    cfg = settings or get_soc_settings()
    active_engine = db_engine or create_soc_engine(cfg)
    session_factory = create_soc_session_factory(active_engine)

    rule_engine = RuleEngine()
    correlator = IncidentCorrelator()
    vector_store = SOCVectorStore(client=qdrant_client, settings=cfg)
    retriever = PlaybookRetriever(vector_store)
    report_generator = EvidenceReportGenerator(retriever)

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        await init_soc_db(active_engine)
        async with session_factory() as session:
            await rule_engine.seed_rules_from_catalog(session, cfg.resolved_rules_dir)
            await session.commit()

        # Lập chỉ mục Knowledge Base (Playbooks & OWASP LLM) vào Qdrant khi khởi động
        try:
            indexed = vector_store.index_knowledge_base(cfg.resolved_knowledge_base_dir)
            logger.info("soc_knowledge_base_indexed", chunks=indexed, mode=cfg.qdrant_mode)
        except Exception as exc:  # pragma: no cover - cô lập lỗi Qdrant không làm sập Ingestion
            logger.warning("soc_knowledge_base_index_failed", error=str(exc))

        try:
            yield
        finally:
            if db_engine is None:
                await active_engine.dispose()

    app_instance = FastAPI(
        title=cfg.app_name,
        version="0.1.0",
        docs_url="/docs" if cfg.app_env != "production" else None,
        redoc_url="/redoc" if cfg.app_env != "production" else None,
        lifespan=lifespan,
    )

    app_instance.state.settings = cfg
    app_instance.state.engine = active_engine
    app_instance.state.session_factory = session_factory
    app_instance.state.rule_engine = rule_engine
    app_instance.state.correlator = correlator
    app_instance.state.vector_store = vector_store
    app_instance.state.report_generator = report_generator
    app_instance.state.limiter = limiter

    app_instance.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.cors_origins,
        allow_credentials=False,
        allow_methods=["GET", "POST", "PATCH", "PUT", "OPTIONS"],
        allow_headers=[
            "Authorization",
            "Content-Type",
            "X-API-Key",
            "X-SOC-API-Key",
            "X-Correlation-ID",
        ],
        expose_headers=["X-Correlation-ID"],
    )

    @app_instance.middleware("http")
    async def security_headers_middleware(request: Request, call_next):
        """Gắn `X-Correlation-ID` và OWASP Security Headers cho mọi phản hồi HTTP."""
        cid = get_correlation_id(request)
        response = await call_next(request)
        response.headers["X-Correlation-ID"] = cid
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        if request.url.path.startswith(cfg.api_v1_prefix):
            response.headers["Cache-Control"] = "no-store"
        return response

    @app_instance.exception_handler(RateLimitExceeded)
    async def rate_limit_handler(request: Request, _exc: RateLimitExceeded) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            content={
                "detail": "Rate limit exceeded.",
                "correlation_id": get_correlation_id(request),
            },
        )

    @app_instance.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
        # S10: ghi log nội bộ chi tiết, tuyệt đối không trả stack trace ra ngoài
        cid = get_correlation_id(request)
        logger.error("soc_unhandled_exception", cid=cid, error_type=type(exc).__name__)
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"detail": "Internal server error.", "correlation_id": cid},
        )

    @app_instance.get("/health", tags=["System"])
    async def health_check() -> dict[str, str]:
        """Kiểm tra trạng thái tiến trình AIGuard SOC (không lộ cấu hình nội bộ)."""
        return {"status": "ok", "service": "aiguard-soc"}

    app_instance.include_router(soc_api_v1_router, prefix=cfg.api_v1_prefix)
    return app_instance


app = create_soc_app()
