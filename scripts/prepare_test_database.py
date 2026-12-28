import asyncio
import os
import subprocess
import sys
from pathlib import Path

from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

ROOT_DIR = Path(__file__).resolve().parents[1]
BACKEND_DIR = ROOT_DIR / "backend"


async def verify_database_identity(
    database_url: str,
) -> None:
    engine = create_async_engine(
        database_url,
        echo=False,
    )

    try:
        async with engine.connect() as connection:
            result = await connection.execute(
                text("SELECT current_database(), current_user")
            )

            database_name, database_user = result.one()

            if database_name != "incidentiq_test":
                raise RuntimeError("Unsafe database: expected incidentiq_test")

            if database_user != "incident_test":
                raise RuntimeError("Unsafe database role: expected incident_test")

            print("[PASS] Connected to dedicated test database")

    finally:
        await engine.dispose()


def main() -> None:
    sys.path.insert(0, str(BACKEND_DIR))

    from app.core.config import settings

    if settings.test_database_url is None:
        raise RuntimeError("TEST_DATABASE_URL is not configured")

    test_url = settings.test_database_url.get_secret_value()

    asyncio.run(verify_database_identity(test_url))

    environment = os.environ.copy()

    environment["DATABASE_URL"] = test_url
    environment["APP_ENV"] = "testing"

    # Avoid treating the test database as a second
    # database inside the Alembic subprocess.
    environment["TEST_DATABASE_URL"] = ""

    print("Applying Alembic migrations to test database...")

    subprocess.run(
        [
            sys.executable,
            "-m",
            "alembic",
            "upgrade",
            "head",
        ],
        cwd=BACKEND_DIR,
        env=environment,
        check=True,
    )

    print("[PASS] Test database migrations completed")


if __name__ == "__main__":
    main()
