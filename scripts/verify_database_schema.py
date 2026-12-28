import argparse
import asyncio
import sys
from pathlib import Path

from sqlalchemy import inspect, text
from sqlalchemy.ext.asyncio import create_async_engine

ROOT_DIR = Path(__file__).resolve().parents[1]
BACKEND_DIR = ROOT_DIR / "backend"

EXPECTED_TABLES = {
    "alembic_version",
    "organizations",
    "users",
    "organization_memberships",
    "refresh_tokens",
    "services",
    "incidents",
    "incident_events",
    "metric_samples",
}


def inspect_database(connection):
    """Inspect the PostgreSQL public schema."""
    inspector = inspect(connection)

    tables = set(inspector.get_table_names(schema="public"))

    missing_tables = EXPECTED_TABLES - tables

    if missing_tables:
        raise RuntimeError(f"Missing database tables: {sorted(missing_tables)}")

    print("\nDatabase tables:")

    for table_name in sorted(tables):
        print(f"  [PASS] {table_name}")

    for table_name in sorted(EXPECTED_TABLES - {"alembic_version"}):
        print(f"\nTable: {table_name}")

        columns = inspector.get_columns(
            table_name,
            schema="public",
        )

        print("  Columns:")

        for column in columns:
            nullable = "NULL" if column["nullable"] else "NOT NULL"

            print(f"    {column['name']}: {column['type']} {nullable}")

        print("  Primary key:")

        primary_key = inspector.get_pk_constraint(
            table_name,
            schema="public",
        )

        print(f"    {primary_key['constrained_columns']}")

        print("  Foreign keys:")

        for foreign_key in inspector.get_foreign_keys(
            table_name,
            schema="public",
        ):
            print(
                f"    {foreign_key['name']}: "
                f"{foreign_key['constrained_columns']} -> "
                f"{foreign_key['referred_table']}."
                f"{foreign_key['referred_columns']}"
            )

        print("  Unique constraints:")

        for constraint in inspector.get_unique_constraints(
            table_name,
            schema="public",
        ):
            print(f"    {constraint['name']}: {constraint['column_names']}")

        print("  Check constraints:")

        for constraint in inspector.get_check_constraints(
            table_name,
            schema="public",
        ):
            print(f"    {constraint['name']}: {constraint['sqltext']}")

        print("  Indexes:")

        for index in inspector.get_indexes(
            table_name,
            schema="public",
        ):
            print(f"    {index['name']}: {index['column_names']}")


async def verify_schema(
    database_url: str,
    expected_database: str,
    expected_user: str,
) -> None:
    """Verify database identity and inspect its schema."""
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

            if database_name != expected_database:
                raise RuntimeError("Unexpected database connection")

            if database_user != expected_user:
                raise RuntimeError("Unexpected database role")

            print(f"Database: {database_name}")
            print(f"Role: {database_user}")

            await connection.run_sync(inspect_database)

            revisions = (
                (
                    await connection.execute(
                        text("SELECT version_num FROM alembic_version")
                    )
                )
                .scalars()
                .all()
            )

            if len(revisions) != 1:
                raise RuntimeError("Expected exactly one applied revision")

            print(f"\nAlembic revision: {revisions[0]}")

            print("\n[PASS] Database schema inspection completed")

    finally:
        await engine.dispose()


def main() -> None:
    parser = argparse.ArgumentParser(description="Inspect IncidentIQ database schema")

    parser.add_argument(
        "--database",
        choices=["development", "test"],
        required=True,
    )

    args = parser.parse_args()

    sys.path.insert(0, str(BACKEND_DIR))

    from app.core.config import settings

    if args.database == "test":
        if settings.test_database_url is None:
            raise RuntimeError("TEST_DATABASE_URL is not configured")

        database_url = settings.test_database_url.get_secret_value()

        expected_database = "incidentiq_test"
        expected_user = "incident_test"

    else:
        database_url = settings.database_url.get_secret_value()

        expected_database = "incidentiq"
        expected_user = "incident_admin"

    asyncio.run(
        verify_schema(
            database_url,
            expected_database,
            expected_user,
        )
    )


if __name__ == "__main__":
    main()
