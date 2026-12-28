import asyncio
import os
import subprocess
import sys
from pathlib import Path

from alembic.config import Config
from alembic.script import ScriptDirectory
from sqlalchemy import inspect, text
from sqlalchemy.ext.asyncio import create_async_engine

ROOT_DIR = Path(__file__).resolve().parents[1]
BACKEND_DIR = ROOT_DIR / "backend"

BASELINE_REVISION = "dd916ab61a37"

AUTH_TABLES = {
    "users",
    "organization_memberships",
    "refresh_tokens",
}

BASELINE_TABLES = {
    "organizations",
    "alembic_version",
}


def get_migration_head() -> str:
    """Return the single available Alembic head."""
    config = Config(str(BACKEND_DIR / "alembic.ini"))

    config.set_main_option(
        "script_location",
        str(BACKEND_DIR / "alembic"),
    )

    scripts = ScriptDirectory.from_config(config)

    head = scripts.get_current_head()

    if head is None:
        raise RuntimeError("No Alembic head revision found")

    revision = scripts.get_revision(head)

    if revision is None or revision.down_revision != BASELINE_REVISION:
        raise RuntimeError(
            "Expected the Step 8 authentication migration "
            "directly after the baseline revision"
        )

    return head


async def verify_state(
    database_url: str,
    expected_revision: str,
    expected_tables: set[str],
    require_empty_auth_tables: bool = False,
) -> None:
    """Validate test database identity and migration state."""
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
                raise RuntimeError("Unsafe database role")

            is_superuser = await connection.scalar(
                text("SELECT rolsuper FROM pg_roles WHERE rolname = current_user")
            )

            if is_superuser is not False:
                raise RuntimeError(
                    "Migration testing requires a restricted PostgreSQL role"
                )

            tables = await connection.run_sync(
                lambda sync_connection: set(
                    inspect(sync_connection).get_table_names(schema="public")
                )
            )

            if tables != expected_tables:
                raise RuntimeError(
                    "Unexpected database schema. "
                    f"Expected: {sorted(expected_tables)}. "
                    f"Found: {sorted(tables)}"
                )

            revisions = (
                (
                    await connection.execute(
                        text("SELECT version_num FROM alembic_version")
                    )
                )
                .scalars()
                .all()
            )

            if revisions != [expected_revision]:
                raise RuntimeError("Unexpected database revision")

            if require_empty_auth_tables:
                for table_name in sorted(AUTH_TABLES):
                    row_exists = await connection.scalar(
                        text(f"SELECT EXISTS (SELECT 1 FROM public.{table_name})")
                    )

                    if row_exists:
                        raise RuntimeError(
                            f"Refusing downgrade: {table_name} contains data"
                        )

            print(f"[PASS] Revision {expected_revision}: {len(tables)} tables")

    finally:
        await engine.dispose()


def run_alembic(
    database_url: str,
    *arguments: str,
) -> None:
    """Run Alembic against the dedicated test database."""
    environment = os.environ.copy()

    environment["DATABASE_URL"] = database_url
    environment["TEST_DATABASE_URL"] = ""
    environment["APP_ENV"] = "testing"

    subprocess.run(
        [
            sys.executable,
            "-m",
            "alembic",
            *arguments,
        ],
        cwd=BACKEND_DIR,
        env=environment,
        check=True,
    )


def main() -> None:
    sys.path.insert(0, str(BACKEND_DIR))

    from app.core.config import settings

    if settings.test_database_url is None:
        raise RuntimeError("TEST_DATABASE_URL is not configured")

    database_url = settings.test_database_url.get_secret_value()

    head = get_migration_head()

    migrated_tables = BASELINE_TABLES | AUTH_TABLES

    print("Checking initial test database state...")

    asyncio.run(
        verify_state(
            database_url,
            head,
            migrated_tables,
            require_empty_auth_tables=True,
        )
    )

    print("\nDowngrading authentication migration...")

    try:
        run_alembic(
            database_url,
            "downgrade",
            BASELINE_REVISION,
        )

        asyncio.run(
            verify_state(
                database_url,
                BASELINE_REVISION,
                BASELINE_TABLES,
            )
        )

    finally:
        print("\nRestoring latest migration...")

        run_alembic(
            database_url,
            "upgrade",
            head,
        )

        asyncio.run(
            verify_state(
                database_url,
                head,
                migrated_tables,
            )
        )

    print("\nChecking for schema drift...")

    run_alembic(
        database_url,
        "check",
    )

    print("\n[PASS] Migration cycle completed")


if __name__ == "__main__":
    main()
