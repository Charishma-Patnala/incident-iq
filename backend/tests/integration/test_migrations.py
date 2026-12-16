from pathlib import Path

import pytest
from alembic.config import Config
from alembic.script import ScriptDirectory
from app.database.base import Base
from app.models import (
    Organization,
    OrganizationMembership,
    RefreshToken,
    User,
)
from sqlalchemy import (
    CheckConstraint,
    UniqueConstraint,
    inspect,
    text,
)
from sqlalchemy.ext.asyncio import AsyncEngine

pytestmark = [
    pytest.mark.integration,
    pytest.mark.database,
]

BACKEND_DIR = Path(__file__).resolve().parents[2]

MODELS = [
    Organization,
    User,
    OrganizationMembership,
    RefreshToken,
]


@pytest.fixture
def migration_scripts() -> ScriptDirectory:
    config = Config(str(BACKEND_DIR / "alembic.ini"))

    config.set_main_option(
        "script_location",
        str(BACKEND_DIR / "alembic"),
    )

    return ScriptDirectory.from_config(config)


async def test_single_migration_head(
    migration_scripts: ScriptDirectory,
):
    assert len(migration_scripts.get_heads()) == 1


async def test_database_revision_matches_head(
    test_engine: AsyncEngine,
    migration_scripts: ScriptDirectory,
):
    expected_head = migration_scripts.get_current_head()

    async with test_engine.connect() as connection:
        result = await connection.execute(
            text("SELECT version_num FROM alembic_version")
        )

        revisions = result.scalars().all()

    assert revisions == [expected_head]


async def test_all_model_tables_are_migrated(
    test_engine: AsyncEngine,
):
    async with test_engine.connect() as connection:
        tables = await connection.run_sync(
            lambda sync_connection: set(
                inspect(sync_connection).get_table_names(schema="public")
            )
        )

    expected_tables = set(Base.metadata.tables) | {"alembic_version"}

    assert tables == expected_tables


@pytest.mark.parametrize(
    "model",
    MODELS,
    ids=lambda model: model.__tablename__,
)
async def test_migrated_columns_match_metadata(
    test_engine: AsyncEngine,
    model,
):
    table = model.__table__

    async with test_engine.connect() as connection:
        actual_columns = await connection.run_sync(
            lambda sync_connection: inspect(sync_connection).get_columns(
                table.name,
                schema="public",
            )
        )

    actual = {column["name"]: column["nullable"] for column in actual_columns}

    expected = {column.name: column.nullable for column in table.columns}

    assert actual == expected


@pytest.mark.parametrize(
    "model",
    MODELS,
    ids=lambda model: model.__tablename__,
)
async def test_migrated_primary_keys(
    test_engine: AsyncEngine,
    model,
):
    table = model.__table__

    async with test_engine.connect() as connection:
        primary_key = await connection.run_sync(
            lambda sync_connection: inspect(sync_connection).get_pk_constraint(
                table.name,
                schema="public",
            )
        )

    expected_columns = [column.name for column in table.primary_key.columns]

    assert primary_key["constrained_columns"] == expected_columns


@pytest.mark.parametrize(
    "model",
    MODELS,
    ids=lambda model: model.__tablename__,
)
async def test_migrated_unique_constraints(
    test_engine: AsyncEngine,
    model,
):
    table = model.__table__

    async with test_engine.connect() as connection:
        constraints = await connection.run_sync(
            lambda sync_connection: inspect(sync_connection).get_unique_constraints(
                table.name,
                schema="public",
            )
        )

    actual_columns = {tuple(constraint["column_names"]) for constraint in constraints}

    expected_columns = {
        tuple(column.name for column in constraint.columns)
        for constraint in table.constraints
        if isinstance(
            constraint,
            UniqueConstraint,
        )
    }

    assert actual_columns == expected_columns


@pytest.mark.parametrize(
    "model",
    MODELS,
    ids=lambda model: model.__tablename__,
)
async def test_migrated_check_constraints(
    test_engine: AsyncEngine,
    model,
):
    table = model.__table__

    async with test_engine.connect() as connection:
        constraints = await connection.run_sync(
            lambda sync_connection: inspect(sync_connection).get_check_constraints(
                table.name,
                schema="public",
            )
        )

    actual_names = {constraint["name"] for constraint in constraints}

    expected_names = {
        constraint.name
        for constraint in table.constraints
        if isinstance(
            constraint,
            CheckConstraint,
        )
    }

    assert actual_names == expected_names


@pytest.mark.parametrize(
    "model",
    MODELS,
    ids=lambda model: model.__tablename__,
)
async def test_migrated_foreign_keys(
    test_engine: AsyncEngine,
    model,
):
    table = model.__table__

    async with test_engine.connect() as connection:
        foreign_keys = await connection.run_sync(
            lambda sync_connection: inspect(sync_connection).get_foreign_keys(
                table.name,
                schema="public",
            )
        )

    actual = {
        (
            tuple(foreign_key["constrained_columns"]),
            foreign_key["referred_table"],
            tuple(foreign_key["referred_columns"]),
            foreign_key.get("options", {}).get("ondelete"),
        )
        for foreign_key in foreign_keys
    }

    expected = {
        (
            tuple(element.parent.name for element in constraint.elements),
            constraint.referred_table.name,
            tuple(element.column.name for element in constraint.elements),
            constraint.ondelete,
        )
        for constraint in table.foreign_key_constraints
    }

    assert actual == expected


@pytest.mark.parametrize(
    "model",
    MODELS,
    ids=lambda model: model.__tablename__,
)
async def test_migrated_indexes(
    test_engine: AsyncEngine,
    model,
):
    table = model.__table__

    async with test_engine.connect() as connection:
        indexes = await connection.run_sync(
            lambda sync_connection: inspect(sync_connection).get_indexes(
                table.name,
                schema="public",
            )
        )

    actual = {
        (
            index["name"],
            tuple(index["column_names"]),
            bool(index["unique"]),
        )
        for index in indexes
        if not index.get("duplicates_constraint")
    }

    expected = {
        (
            index.name,
            tuple(column.name for column in index.columns),
            bool(index.unique),
        )
        for index in table.indexes
    }

    assert actual == expected


async def test_authentication_tables_are_empty(
    test_engine: AsyncEngine,
):
    """Confirm test data does not persist between tests."""
    async with test_engine.connect() as connection:
        for table_name in (
            "users",
            "organization_memberships",
            "refresh_tokens",
        ):
            row_exists = await connection.scalar(
                text(f"SELECT EXISTS (SELECT 1 FROM public.{table_name})")
            )

            assert row_exists is False
