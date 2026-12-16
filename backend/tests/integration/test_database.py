import pytest
from app.database.session import engine
from httpx import AsyncClient
from sqlalchemy import text


@pytest.mark.integration
@pytest.mark.database
async def test_database_connection():
    try:
        async with engine.connect() as connection:
            result = await connection.execute(text("SELECT 1"))

            assert result.scalar_one() == 1

    finally:
        await engine.dispose()


@pytest.mark.integration
@pytest.mark.database
async def test_readiness_endpoint(client: AsyncClient):
    response = await client.get("/api/v1/health/ready")

    assert response.status_code == 200

    data = response.json()

    assert data["status"] == "ready"
    assert data["database"] == "connected"


@pytest.mark.integration
@pytest.mark.database
async def test_organizations_table_exists():
    try:
        async with engine.connect() as connection:
            result = await connection.execute(
                text(
                    """
                    SELECT EXISTS (
                        SELECT 1
                        FROM information_schema.tables
                        WHERE table_schema = 'public'
                        AND table_name = 'organizations'
                    )
                    """
                )
            )

            assert result.scalar_one() is True

    finally:
        await engine.dispose()
