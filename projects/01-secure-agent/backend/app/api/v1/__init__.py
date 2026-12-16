"""API v1 router registry for AgentShield Security Gateway."""

from fastapi import APIRouter

from app.api.v1 import admin, approvals, auth, chat

api_v1_router = APIRouter()
api_v1_router.include_router(auth.router)
api_v1_router.include_router(chat.router)
api_v1_router.include_router(approvals.router)
api_v1_router.include_router(admin.router)

__all__ = ["api_v1_router"]
