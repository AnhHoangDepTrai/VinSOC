"""FastAPI Entrypoint & Application Factory for Project 01: AgentShield Security Gateway.

Bảo mật tầng HTTP Gateway:
- Gắn cứng Security Response Headers (`X-Content-Type-Options`, `X-Frame-Options`,
  `Referrer-Policy`, `Permissions-Policy`, `Cache-Control: no-store` cho `/api/`) và truyền tiếp
  `X-Correlation-ID`.
- Bật CORS chặt theo `settings.cors_origins`, Rate Limiting qua `slowapi`, và Global Exception
  Handler giấu stack trace nội bộ (S10).
- Lifespan khởi tạo bảng + DB triggers bất biến (T08), seed 4 vai trò RBAC chuẩn, và quản lý vòng
  đời nền của `SOCEventExporter` bất đồng bộ sang Project 02.
"""

from __future__ import annotations

import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import httpx
import structlog
from fastapi import FastAPI, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic_ai.models import Model
from slowapi.errors import RateLimitExceeded
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncEngine

from app.agent.core import SecureAgentOrchestrator, build_secure_agent
from app.api.deps import TokenRevocationStore, get_correlation_id, limiter
from app.api.v1 import api_v1_router
from app.audit.exporter import SOCEventExporter
from app.audit.logger import AuditLogger
from app.core.config import Settings, get_settings
from app.core.database import (
    create_engine_from_settings,
    create_session_factory,
    init_db,
)
from app.core.security import hash_password
from app.models.user import RoleName, User
from app.security.rbac import RBACEngine

logger = structlog.get_logger(__name__)


async def _bootstrap_dev_environment(app: FastAPI) -> None:
    """Khởi tạo thư mục sandbox mẫu & (tùy chọn) tài khoản dev khi `DEV_SEED_PASSWORD` được đặt.

    Why (S07):
        Tuyệt đối không hardcode mật khẩu trong source code; chỉ tạo tài khoản mẫu ở môi trường
        `development` nếu kỹ sư chủ động cấp biến môi trường `DEV_SEED_PASSWORD` (>= 10 ký tự).
    """
    cfg: Settings = app.state.settings
    docs_dir = cfg.resolved_sandbox_docs_dir
    docs_dir.mkdir(parents=True, exist_ok=True)
    sample_doc = docs_dir / "security_policy.md"
    if not sample_doc.exists():
        sample_doc.write_text(
            "# AgentShield Security Policy\n"
            "All high-risk database queries require Human-in-the-Loop approval (T07).\n"
            "Contact security operations at soc-team@vinsoc.local.\n",
            encoding="utf-8",
        )

    async with app.state.session_factory() as session:
        roles = await RBACEngine.seed_default_roles(session)
        dev_seed_pw = os.environ.get("DEV_SEED_PASSWORD", "").strip()
        if cfg.app_env == "development" and len(dev_seed_pw) >= 10:
            demo_accounts = (
                ("sec_admin", "admin@vinsoc.local", RoleName.ADMIN.value),
                ("soc_analyst", "analyst@vinsoc.local", RoleName.SECURITY_ANALYST.value),
                ("normal_emp", "emp@vinsoc.local", RoleName.STANDARD_USER.value),
                ("compliance_auditor", "auditor@vinsoc.local", RoleName.AUDITOR.value),
            )
            for username, email, role_name in demo_accounts:
                exists = (
                    await session.execute(select(User).where(User.username == username))
                ).scalar_one_or_none()
                if exists is None:
                    session.add(
                        User(
                            username=username,
                            email=email,
                            hashed_password=hash_password(dev_seed_pw),
                            role_id=roles[role_name].id,
                        )
                    )
        await session.commit()


def create_app(
    *,
    settings: Settings | None = None,
    db_engine: AsyncEngine | None = None,
    soc_transport: httpx.AsyncBaseTransport | None = None,
    agent_model: Model | str | None = None,
    start_background_exporter: bool = True,
    extra_allowed_sql_tables: frozenset[str] = frozenset(),
) -> FastAPI:
    """App factory hỗ trợ cả chạy production lẫn kiểm thử tích hợp cô lập hoàn toàn."""
    cfg = settings or get_settings()
    active_engine = db_engine or create_engine_from_settings(cfg)
    session_factory = create_session_factory(active_engine)

    exporter = SOCEventExporter(
        session_factory=session_factory,
        settings=cfg,
        transport=soc_transport,
    )
    audit_logger = AuditLogger(settings=cfg, exporter=exporter)
    secure_agent = build_secure_agent(model=agent_model, settings=cfg)
    orchestrator = SecureAgentOrchestrator(
        settings=cfg,
        agent=secure_agent,
        extra_allowed_sql_tables=extra_allowed_sql_tables,
    )

    @asynccontextmanager
    async def lifespan(app_instance: FastAPI) -> AsyncIterator[None]:
        await init_db(active_engine)
        await _bootstrap_dev_environment(app_instance)
        if start_background_exporter:
            await exporter.start()
        try:
            yield
        finally:
            if start_background_exporter:
                await exporter.stop()
            else:
                await exporter.aclose()
            if db_engine is None:
                await active_engine.dispose()

    app_instance = FastAPI(
        title=cfg.app_name,
        version="0.1.0",
        docs_url="/docs" if cfg.app_env != "production" else None,
        redoc_url="/redoc" if cfg.app_env != "production" else None,
        lifespan=lifespan,
    )

    # Gắn dependencies lõi vào app.state (tránh biến toàn cục khó cô lập)
    app_instance.state.settings = cfg
    app_instance.state.engine = active_engine
    app_instance.state.session_factory = session_factory
    app_instance.state.soc_exporter = exporter
    app_instance.state.audit_logger = audit_logger
    app_instance.state.orchestrator = orchestrator
    app_instance.state.revocation_store = TokenRevocationStore()
    app_instance.state.limiter = limiter

    app_instance.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.cors_origins,
        allow_credentials=False,
        allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-Correlation-ID"],
        expose_headers=["X-Correlation-ID"],
    )

    @app_instance.middleware("http")
    async def security_headers_and_correlation_middleware(request: Request, call_next):
        """Gắn `X-Correlation-ID` và các HTTP Security Header chuẩn OWASP trên mọi phản hồi."""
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
                "detail": "Rate limit exceeded. Please retry later.",
                "correlation_id": get_correlation_id(request),
            },
        )

    @app_instance.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
        # S10: ghi log nội bộ chi tiết nhưng TUYỆT ĐỐI không lộ stack trace ra client
        cid = get_correlation_id(request)
        logger.error("unhandled_gateway_exception", cid=cid, error_type=type(exc).__name__)
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={
                "detail": "Internal server error.",
                "correlation_id": cid,
            },
        )

    @app_instance.get("/health", tags=["System"])
    async def health_check() -> dict[str, str]:
        """Endpoint kiểm tra sức khỏe tiến trình (không tiết lộ cấu hình hay thông tin DB)."""
        return {"status": "ok", "service": "agentshield"}

    app_instance.include_router(api_v1_router, prefix=cfg.api_v1_prefix)
    return app_instance


app = create_app()
