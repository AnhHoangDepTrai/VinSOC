"""API v1 router registry cho Project 02 — AIGuard SOC."""

from fastapi import APIRouter

from app.api.v1 import copilot, incidents, ingest, rules

soc_api_v1_router = APIRouter()
soc_api_v1_router.include_router(ingest.router)
soc_api_v1_router.include_router(incidents.router)
soc_api_v1_router.include_router(rules.router)
soc_api_v1_router.include_router(copilot.router)

__all__ = ["soc_api_v1_router"]
