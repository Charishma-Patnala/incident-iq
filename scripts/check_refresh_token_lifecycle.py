"""Verify refresh token lifecycle against the test database."""

import asyncio
import sys
from pathlib import Path
from uuid import uuid4

from sqlalchemy import delete, select, text

ROOT_DIR = Path(__file__).resolve().parents[1]

sys.path.insert(
    0,
    str(ROOT_DIR / "backend"),
)

from app.core.config import settings  # noqa: E402
from app.database.session import (  # noqa: E402
    create_database_engine,
    create_session_factory,
)
from app.models.refresh_token import RefreshToken  # noqa: E402
from app.models.user import User  # noqa: E402
from app.security.exceptions import (  # noqa: E402
    InvalidRefreshTokenError,
    RefreshTokenReuseError,
)
from app.security.refresh_token import (  # noqa: E402
    hash_refresh_token,
)
from app.services.refresh_token import (  # noqa: E402
    RefreshTokenService,
)


async def main() -> None:
    if settings.test_database_url is None:
        raise RuntimeError("TEST_DATABASE_URL is required")

    engine = create_database_engine(settings.test_database_url.get_secret_value())

    session_factory = create_session_factory(engine)

    user_id = uuid4()
    database_verified = False

    try:
        async with engine.connect() as connection:
            result = await connection.execute(
                text("SELECT current_database(), current_user")
            )

            database_name, database_user = result.one()

            if database_name != "incidentiq_test" or database_user != "incident_test":
                raise RuntimeError("Unsafe database connection")

        database_verified = True

        print("[PASS] Dedicated test database verified")

        async with session_factory.begin() as session:
            session.add(
                User(
                    id=user_id,
                    email=f"refresh-check-{user_id}@example.com",
                    full_name="Refresh Lifecycle Verification",
                    password_hash="test-only-placeholder",
                    is_active=True,
                )
            )

        service = RefreshTokenService(
            session_factory,
            expire_days=7,
        )

        first = await service.issue(user_id)

        print("[PASS] Initial refresh token issued")

        async with session_factory() as session:
            stored = await session.scalar(
                select(RefreshToken).where(RefreshToken.id == first.token_id)
            )

            assert stored is not None

            assert stored.token_hash == hash_refresh_token(first.refresh_token)

            assert stored.token_hash != first.refresh_token

        print("[PASS] Only token digest persisted")

        second = await service.rotate(first.refresh_token)

        assert first.refresh_token != second.refresh_token
        assert first.family_id == second.family_id
        assert first.expires_at == second.expires_at

        print("[PASS] Refresh token rotation")
        print("[PASS] Token family preserved")
        print("[PASS] Absolute expiration preserved")

        independent = await service.issue(user_id)

        assert independent.family_id != first.family_id

        print("[PASS] Independent session created")

        try:
            await service.rotate(first.refresh_token)
        except RefreshTokenReuseError:
            print("[PASS] Refresh token reuse detected")
        else:
            raise AssertionError("Reused token was accepted")

        async with session_factory() as session:
            family_tokens = await session.scalars(
                select(RefreshToken).where(
                    RefreshToken.user_id == user_id,
                    RefreshToken.family_id == first.family_id,
                )
            )

            tokens = family_tokens.all()

            assert len(tokens) == 2

            assert all(token.revoked_at is not None for token in tokens)

        print("[PASS] Family revocation committed")

        try:
            await service.rotate(second.refresh_token)
        except InvalidRefreshTokenError:
            print("[PASS] Revoked replacement rejected")
        else:
            raise AssertionError("Revoked replacement was accepted")

        replacement = await service.rotate(independent.refresh_token)

        print("[PASS] Independent session preserved")

        assert await service.revoke(replacement.refresh_token) == 1

        print("[PASS] Logout revocation")

        assert await service.revoke(replacement.refresh_token) == 0

        print("[PASS] Idempotent logout")

    finally:
        try:
            if database_verified:
                async with session_factory.begin() as session:
                    await session.execute(delete(User).where(User.id == user_id))

                print("[PASS] Temporary test data removed")
        finally:
            await engine.dispose()

    print()
    print("Refresh token lifecycle verification: PASS")


if __name__ == "__main__":
    asyncio.run(main())
