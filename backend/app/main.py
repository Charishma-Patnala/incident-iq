from contextlib import asynccontextmanager
from pathlib import Path

import structlog
from app.api.v1.router import api_router
from app.core.config import settings
from app.core.exception_handlers import (
    AccessAuthenticationError,
    AuthorizationError,
    access_authentication_exception_handler,
    authorization_exception_handler,
    internal_server_error_handler,
    request_validation_exception_handler,
    tenant_isolation_exception_handler,
)
from app.core.logging_config import configure_logging
from app.database.session import engine
from app.middleware.request_id import RequestIDMiddleware
from app.security.exceptions import TenantIsolationError
from fastapi import FastAPI
from fastapi.exceptions import RequestValidationError
from fastapi.staticfiles import StaticFiles

configure_logging()

logger = structlog.get_logger()


@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info(
        "application_started",
        application=settings.app_name,
        environment=settings.app_env,
    )

    try:
        yield

    finally:
        await engine.dispose()
        logger.info("application_stopped")


app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    description=("Enterprise Intelligent Incident Management Platform"),
    debug=False,
    lifespan=lifespan,
)

app.add_exception_handler(
    RequestValidationError,
    request_validation_exception_handler,
)

app.add_exception_handler(
    AccessAuthenticationError,
    access_authentication_exception_handler,
)

app.add_exception_handler(
    AuthorizationError,
    authorization_exception_handler,
)

app.add_exception_handler(
    TenantIsolationError,
    tenant_isolation_exception_handler,
)

app.add_exception_handler(
    Exception,
    internal_server_error_handler,
)

app.add_middleware(RequestIDMiddleware)

app.include_router(
    api_router,
    prefix="/api/v1",
)


@app.get("/", tags=["Root"])
async def root():
    return {
        "application": settings.app_name,
        "version": settings.app_version,
        "environment": settings.app_env,
        "message": "IncidentIQ API is running",
    }


# The API works independently when frontend assets have not been built.
dashboard_dir = Path(__file__).resolve().parents[2] / "frontend" / "dist"
if dashboard_dir.is_dir():
    app.mount(
        "/dashboard", StaticFiles(directory=dashboard_dir, html=True), name="dashboard"
    )
