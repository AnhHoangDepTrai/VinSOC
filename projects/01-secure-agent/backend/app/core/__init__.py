"""Core infrastructure exports for AgentShield backend."""

from app.core.config import Settings, get_settings
from app.core.database import (
    AsyncSessionLocal,
    Base,
    acquire_audit_chain_lock,
    create_engine_from_settings,
    create_session_factory,
    engine,
    get_db,
    init_db,
    install_audit_immutability_triggers,
)
from app.core.security import (
    AuthenticationError,
    TokenPayload,
    compute_audit_entry_hash,
    compute_tool_args_hash,
    create_access_token,
    decode_access_token,
    hash_password,
    verify_constant_time,
    verify_password,
)

__all__ = [
    "AsyncSessionLocal",
    "AuthenticationError",
    "Base",
    "Settings",
    "TokenPayload",
    "acquire_audit_chain_lock",
    "compute_audit_entry_hash",
    "compute_tool_args_hash",
    "create_access_token",
    "create_engine_from_settings",
    "create_session_factory",
    "decode_access_token",
    "engine",
    "get_db",
    "get_settings",
    "hash_password",
    "init_db",
    "install_audit_immutability_triggers",
    "verify_constant_time",
    "verify_password",
]
