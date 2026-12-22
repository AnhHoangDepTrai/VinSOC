"""Cấu hình ứng dụng cho Project 02 — AIGuard SOC (P03, P08, S07).

Trust Boundary:
- Mọi secret (`soc_ingest_api_key`, `soc_analyst_api_key`, `qdrant_api_key`) nạp qua biến môi
  trường; môi trường `production` bắt buộc từ chối khởi động nếu dùng key mặc định yếu hoặc SQLite.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class SOCSettings(BaseSettings):
    """Cấu hình runtime độc lập của AIGuard SOC (không dùng chung DB/env với Project 01)."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    app_name: str = "AIGuard SOC"
    app_env: Literal["development", "test", "staging", "production"] = "development"
    debug: bool = False
    api_v1_prefix: str = "/api/v1"
    cors_origins: list[str] = Field(
        default_factory=lambda: ["http://localhost:5174", "http://127.0.0.1:5174"]
    )

    # Xác thực đường đẩy log từ Project 01 (AgentShield) và giao diện SOC Analyst
    soc_ingest_api_key: str = "dev-internal-soc-ingest-token"
    soc_analyst_api_key: str = "dev-soc-analyst-console-key"

    # Database riêng biệt hoàn toàn cho Project 02 (`aiguard_soc` — P03)
    database_url: str = "postgresql+asyncpg://postgres:postgres@localhost:5432/aiguard_soc"
    db_pool_size: int = Field(default=10, ge=1, le=100)
    db_max_overflow: int = Field(default=20, ge=0, le=200)

    # Qdrant Vector Store ('memory' cho dev/test cô lập; 'remote' kết nối Qdrant server)
    qdrant_mode: Literal["memory", "remote"] = "memory"
    qdrant_url: str = "http://localhost:6333"
    qdrant_api_key: str | None = None
    qdrant_collection: str = "soc_knowledge_base"
    vector_dimension: int = Field(default=384, ge=64, le=1536)

    # Đường dẫn nạp luật phát hiện YAML và kho tri thức IR Playbook
    rules_catalog_dir: str = "./app/detection/rules_catalog"
    knowledge_base_dir: str = "./knowledge_base"

    @model_validator(mode="after")
    def enforce_production_hardening(self) -> SOCSettings:
        """Cưỡng chế Fail-Closed ở production: chặn DEBUG, key mặc định yếu (S07) và SQLite."""
        if self.app_env == "production":
            if self.debug:
                raise ValueError("DEBUG must be False in production.")
            if self.soc_ingest_api_key.startswith("dev-") or len(self.soc_ingest_api_key) < 24:
                raise ValueError("SOC_INGEST_API_KEY must be a strong production secret.")
            if self.soc_analyst_api_key.startswith("dev-") or len(self.soc_analyst_api_key) < 24:
                raise ValueError("SOC_ANALYST_API_KEY must be a strong production secret.")
            if self.database_url.startswith("sqlite"):
                raise ValueError("SQLite is not permitted in production for AIGuard SOC.")
        return self

    @property
    def is_sqlite(self) -> bool:
        """Kiểm tra database URL hiện tại có phải SQLite hay không."""
        return self.database_url.startswith("sqlite")

    @property
    def resolved_rules_dir(self) -> Path:
        """Đường dẫn tuyệt đối thư mục chứa file YAML detection rules."""
        return Path(self.rules_catalog_dir).resolve()

    @property
    def resolved_knowledge_base_dir(self) -> Path:
        """Đường dẫn tuyệt đối thư mục chứa Playbooks / OWASP LLM tài liệu nạp vào Qdrant."""
        return Path(self.knowledge_base_dir).resolve()


@lru_cache(maxsize=1)
def get_soc_settings() -> SOCSettings:
    """Trả về thể hiện cấu hình `SOCSettings` đã cache."""
    return SOCSettings()
