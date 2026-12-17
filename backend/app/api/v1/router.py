from app.api.v1.endpoints import auth, health, organizations
from fastapi import APIRouter

api_router = APIRouter()

api_router.include_router(
    health.router,
    prefix="/health",
    tags=["Health"],
)

api_router.include_router(
    auth.router,
    prefix="/auth",
)

api_router.include_router(
    organizations.router,
    prefix="/organizations",
)
