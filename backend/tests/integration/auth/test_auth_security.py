import pytest
from app.models.refresh_token import RefreshToken
from app.models.user import User
from app.schemas.auth import LoginRequest, RefreshRequest
from app.security.refresh_token import hash_refresh_token
from app.services.exceptions import (
    InvalidCredentialsError,
    InvalidSessionError,
)
from pwdlib import PasswordHash
from pwdlib.hashers.argon2 import Argon2Hasher
from sqlalchemy import func, select

pytestmark = [
    pytest.mark.integration,
    pytest.mark.database,
]


def make_legacy_hash(password):
    return PasswordHash(
        (
            Argon2Hasher(
                memory_cost=512,
                time_cost=1,
                parallelism=1,
                hash_len=32,
                salt_len=16,
            ),
        )
    ).hash(password)


async def test_successful_login_upgrades_password_hash(
    auth14_context,
):
    context = auth14_context
    request = context.registration()

    registered = await context.service.register(request)

    legacy_hash = make_legacy_hash(request.password.get_secret_value())

    async with context.factory.begin() as session:
        user = await session.get(User, registered.user.id)
        user.password_hash = legacy_hash

    await context.service.login(
        LoginRequest(
            email=request.email,
            password=request.password,
        )
    )

    async with context.factory() as session:
        user = await session.get(User, registered.user.id)
        updated_hash = user.password_hash

    assert updated_hash != legacy_hash

    result = await context.passwords.verify_and_update_async(
        request.password.get_secret_value(),
        updated_hash,
    )

    assert result.verified
    assert result.updated_hash is None


async def test_registration_rolls_back_on_refresh_failure(
    auth14_context,
    monkeypatch,
):
    context = auth14_context
    request = context.registration()

    original_issue = context.refresh.issue_in_transaction

    async def failing_issue(session, user_id):
        await original_issue(session, user_id)

        raise RuntimeError("Simulated refresh issuance failure")

    monkeypatch.setattr(
        context.refresh,
        "issue_in_transaction",
        failing_issue,
    )

    with pytest.raises(
        RuntimeError,
        match="Simulated refresh issuance failure",
    ):
        await context.service.register(request)

    async with context.factory() as session:
        user = await session.scalar(select(User).where(User.email == request.email))

    assert user is None


async def test_registration_rolls_back_on_jwt_failure(
    auth14_context,
    monkeypatch,
):
    context = auth14_context
    request = context.registration()

    def failing_jwt(user_id):
        raise RuntimeError("Simulated JWT failure")

    monkeypatch.setattr(
        context.jwt,
        "create_access_token",
        failing_jwt,
    )

    with pytest.raises(RuntimeError, match="Simulated JWT failure"):
        await context.service.register(request)

    async with context.factory() as session:
        user = await session.scalar(select(User).where(User.email == request.email))

    assert user is None


async def test_login_rolls_back_hash_upgrade_and_session(
    auth14_context,
    monkeypatch,
):
    context = auth14_context
    request = context.registration()

    registered = await context.service.register(request)

    legacy_hash = make_legacy_hash(request.password.get_secret_value())

    async with context.factory.begin() as session:
        user = await session.get(User, registered.user.id)
        user.password_hash = legacy_hash

    def failing_jwt(user_id):
        raise RuntimeError("Simulated login JWT failure")

    monkeypatch.setattr(
        context.jwt,
        "create_access_token",
        failing_jwt,
    )

    with pytest.raises(RuntimeError, match="Simulated login JWT failure"):
        await context.service.login(
            LoginRequest(
                email=request.email,
                password=request.password,
            )
        )

    async with context.factory() as session:
        user = await session.get(User, registered.user.id)

        count = await session.scalar(
            select(func.count())
            .select_from(RefreshToken)
            .where(RefreshToken.user_id == registered.user.id)
        )

    assert user.password_hash == legacy_hash
    assert count == 1


async def test_refresh_rolls_back_when_jwt_generation_fails(
    auth14_context,
    monkeypatch,
):
    context = auth14_context

    registered = await context.service.register(context.registration())

    raw_token = registered.tokens.refresh_token.get_secret_value()

    def failing_jwt(user_id):
        raise RuntimeError("Simulated refresh JWT failure")

    with monkeypatch.context() as patch:
        patch.setattr(
            context.jwt,
            "create_access_token",
            failing_jwt,
        )

        with pytest.raises(
            RuntimeError,
            match="Simulated refresh JWT failure",
        ):
            await context.service.refresh(RefreshRequest(refresh_token=raw_token))

    async with context.factory() as session:
        tokens = (
            await session.scalars(
                select(RefreshToken).where(RefreshToken.user_id == registered.user.id)
            )
        ).all()

    assert len(tokens) == 1
    assert tokens[0].revoked_at is None
    assert tokens[0].replaced_by_id is None
    assert tokens[0].token_hash == hash_refresh_token(raw_token)

    response = await context.service.refresh(RefreshRequest(refresh_token=raw_token))

    assert response.refresh_token.get_secret_value() != raw_token


async def test_authentication_response_excludes_password_hash(
    auth14_context,
):
    context = auth14_context
    request = context.registration()

    response = await context.service.register(request)

    serialized = response.model_dump(mode="json")

    assert "password" not in serialized["user"]
    assert "password_hash" not in serialized["user"]
    assert request.password.get_secret_value() not in repr(response)

    assert response.tokens.access_token.get_secret_value() not in repr(response)

    assert response.tokens.refresh_token.get_secret_value() not in repr(response)


async def test_login_failure_does_not_expose_password(
    auth14_context,
):
    context = auth14_context
    request = context.registration()

    await context.service.register(request)

    password = "sensitive-incorrect-password"

    with pytest.raises(InvalidCredentialsError) as error:
        await context.service.login(
            LoginRequest(
                email=request.email,
                password=password,
            )
        )

    assert password not in str(error.value)
    assert request.email not in str(error.value)


async def test_inactive_refresh_user_revokes_all_sessions(
    auth14_context,
):
    context = auth14_context
    request = context.registration()

    registered = await context.service.register(request)

    await context.service.login(
        LoginRequest(
            email=request.email,
            password=request.password,
        )
    )

    async with context.factory.begin() as session:
        user = await session.get(User, registered.user.id)
        user.is_active = False

    with pytest.raises(InvalidSessionError):
        await context.service.refresh(
            RefreshRequest(refresh_token=registered.tokens.refresh_token)
        )

    async with context.factory() as session:
        tokens = (
            await session.scalars(
                select(RefreshToken).where(RefreshToken.user_id == registered.user.id)
            )
        ).all()

    assert len(tokens) == 2
    assert all(token.revoked_at is not None for token in tokens)


async def test_transactional_issue_requires_transaction(
    auth14_context,
):
    context = auth14_context

    registered = await context.service.register(context.registration())

    async with context.factory() as session:
        with pytest.raises(
            RuntimeError,
            match="requires an active transaction",
        ):
            await context.refresh.issue_in_transaction(
                session,
                registered.user.id,
            )


async def test_transactional_issue_can_be_rolled_back(
    auth14_context,
):
    context = auth14_context

    registered = await context.service.register(context.registration())

    async with context.factory() as session:
        transaction = await session.begin()

        issued = await context.refresh.issue_in_transaction(
            session,
            registered.user.id,
        )

        await transaction.rollback()

    async with context.factory() as session:
        token = await session.get(
            RefreshToken,
            issued.token_id,
        )

    assert token is None
