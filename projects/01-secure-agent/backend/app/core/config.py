"""Cấu hình ứng dụng có kiểm định bảo mật chặt chẽ (P08, S07)."""

from __future__ import annotations

import secrets
from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_ALLOWED_JWT_ALGORITHMS = frozenset({"HS256", "HS384", "HS512"})


class Settings(BaseSettings):
    """Cấu hình runtime nạp từ biến môi trường / file `.env`, cấm secret yếu ở production."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # Application
    app_name: str = "AgentShield"
    app_env: Literal["development", "test", "staging", "production"] = "development"
    debug: bool = False
    api_v1_prefix: str = "/api/v1"
    cors_origins: list[str] = Field(
        default_factory=lambda: ["http://localhost:5173", "http://127.0.0.1:5173"]
    )

    # Xác thực & Mật mã (tự sinh khóa CSPRNG tạm khi dev/test; bắt buộc đặt qua env ở production)
    jwt_secret_key: str = Field(
        default_factory=lambda: secrets.token_urlsafe(48),
        min_length=32,
    )
    jwt_algorithm: str = "HS256"
    jwt_issuer: str = "agentshield"
    access_token_expire_minutes: int = Field(default=30, ge=5, le=1440)

    # Cơ sở dữ liệu (Production bắt buộc PostgreSQL asyncpg; dev/test cho phép SQLite aiosqlite)
    database_url: str = "postgresql+asyncpg://postgres:postgres@localhost:5432/secure_agent"
    db_pool_size: int = Field(default=10, ge=1, le=100)
    db_max_overflow: int = Field(default=20, ge=0, le=200)
    db_query_statement_timeout_ms: int = Field(default=5000, ge=500, le=60000)

    # Rate Limiting
    chat_rate_limit: str = "30/minute"
    auth_rate_limit: str = "10/minute"

    # LLM Runtime (PydanticAI)
    llm_model: str = "google-gla:gemini-2.5-flash"
    gemini_api_key: str | None = None
    openai_api_key: str | None = None
    groq_api_key: str | None = None

    # Kiểm soát bảo mật & Sandbox (Jail đọc file, TTL phê duyệt HITL, ngưỡng chặn T01)
    sandbox_allowed_docs_dir: str = "./sandbox_docs"
    approval_ttl_minutes: int = Field(default=15, ge=1, le=1440)
    injection_block_threshold: float = Field(default=0.70, ge=0.1, le=1.0)

    # Chuỗi băm Audit chống sửa đổi (T08) — Genesis hash 64 ký tự hex cố định
    audit_genesis_hash: str = (
        "0000000000000000000000000000000000000000000000000000000000000000"
    )

    # Đẩy sự kiện bất đồng bộ sang Project 02 (AIGuard SOC)
    soc_ingest_url: str = "http://localhost:8002/api/v1/ingest"
    soc_api_key: str = "dev-internal-soc-ingest-token"
    soc_export_timeout_seconds: float = Field(default=3.0, ge=0.5, le=30.0)
    soc_export_max_retries: int = Field(default=5, ge=1, le=20)
    soc_queue_maxsize: int = Field(default=1000, ge=50, le=50000)

    @field_validator("jwt_algorithm")
    @classmethod
    def validate_jwt_algorithm(cls, value: str) -> str:
        """Chặn thuật toán JWT yếu hoặc `alg=none` nhằm chống giả mạo chữ ký token."""
        normalized = value.upper()
        if normalized not in _ALLOWED_JWT_ALGORITHMS:
            raise ValueError(
                f"Unsupported JWT algorithm '{value}'. Allowed: {sorted(_ALLOWED_JWT_ALGORITHMS)}"
            )
        return normalized

    @field_validator("audit_genesis_hash")
    @classmethod
    def validate_genesis_hash(cls, value: str) -> str:
        """Bảo đảm Genesis hash là chuỗi hex SHA-256 hợp lệ dài đúng 64 ký tự."""
        normalized = value.lower()
        if len(normalized) != 64:
            raise ValueError("audit_genesis_hash must be exactly 64 hex characters.")
        try:
            int(normalized, 16)
        except ValueError as exc:
            raise ValueError(
                "audit_genesis_hash must contain only hexadecimal characters."
            ) from exc
        return normalized

    @model_validator(mode="after")
    def enforce_production_hardening(self) -> Settings:
        """Từ chối khởi động production nếu còn DEBUG=True, secret mặc định (S07) hoặc SQLite."""
        if self.app_env == "production":
            if self.debug:
                raise ValueError("DEBUG must be False in production.")
            if (
                "jwt_secret_key" not in self.model_fields_set
                or "change-this" in self.jwt_secret_key.lower()
            ):
                raise ValueError(
                    "JWT_SECRET_KEY must be explicitly configured with a strong secret in prod."
                )
            if self.soc_api_key.startswith("dev-"):
                raise ValueError("SOC_API_KEY must be replaced with a production credential.")
            if self.database_url.startswith("sqlite"):
                raise ValueError("SQLite is not permitted as the database backend in production.")
        return self

    @property
    def resolved_sandbox_docs_dir(self) -> Path:
        """Trả về đường dẫn tuyệt đối đã resolve làm gốc Directory Jail cho `file_reader`."""
        return Path(self.sandbox_allowed_docs_dir).resolve()

    @property
    def is_sqlite(self) -> bool:
        """Kiểm tra cấu hình hiện tại có đang dùng backend SQLite hay không."""
        return self.database_url.startswith("sqlite")


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Trả về thể hiện `Settings` đã cache (tránh đọc lặp `.env`)."""
    return Settings()
