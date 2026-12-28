from app.api.v1.endpoints import (
    auth,
    health,
    incidents,
    metrics,
    notifications,
    organizations,
    telemetry,
    workspaces,
)
from fastapi import APIRouter

api_router = APIRouter()

api_router.include_router(
    health.router,
    prefix="/health",
)

api_router.include_router(
    auth.router,
    prefix="/auth",
)

api_router.include_router(
    organizations.router,
    prefix="/organizations",
)

api_router.include_router(workspaces.router, prefix="/organizations")
api_router.include_router(incidents.router, prefix="/organizations")

api_router.include_router(metrics.router, prefix="/organizations")
api_router.include_router(notifications.router, prefix="/organizations")

api_router.include_router(telemetry.management_router, prefix="/organizations")
api_router.include_router(telemetry.ingestion_router, prefix="/telemetry")
