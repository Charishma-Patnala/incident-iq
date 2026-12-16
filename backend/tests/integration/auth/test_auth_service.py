import pytest
from app.models.membership import OrganizationMembership
from app.models.refresh_token import RefreshToken
from app.models.user import User
from app.schemas.auth import (
    LoginRequest,
    LogoutRequest,
    RefreshRequest,
)
from app.security.refresh_token import hash_refresh_token
from app.services.exceptions import (
    InvalidCredentialsError,
    InvalidSessionError,
    RegistrationConflictError,
)
from sqlalchemy import func, select

pytestmark = [
    pytest.mark.integration,
    pytest.mark.database,
]


async def test_register_creates_user_and_session(auth14_context):
    context = auth14_context
    request = context.registration()

    response = await context.service.register(request)

    assert response.user.email == request.email
    assert response.user.full_name == request.full_name
    assert response.user.is_active is True

    claims = context.jwt.decode_access_token(
        response.tokens.access_token.get_secret_value()
    )

    assert claims.user_id == response.user.id

    async with context.factory() as session:
        user = await session.get(User, response.user.id)

        assert user is not None
        assert user.password_hash != request.password.get_secret_value()

        assert await context.passwords.verify_password_async(
            request.password.get_secret_value(),
            user.password_hash,
        )

        tokens = (
            await session.scalars(
                select(RefreshToken).where(RefreshToken.user_id == user.id)
            )
        ).all()

        assert len(tokens) == 1

        raw_token = response.tokens.refresh_token.get_secret_value()

        assert tokens[0].token_hash == hash_refresh_token(raw_token)
        assert tokens[0].token_hash != raw_token
        assert tokens[0].revoked_at is None


async def test_registration_does_not_assign_membership(
    auth14_context,
):
    context = auth14_context

    response = await context.service.register(context.registration())

    async with context.factory() as session:
        count = await session.scalar(
            select(func.count())
            .select_from(OrganizationMembership)
            .where(OrganizationMembership.user_id == response.user.id)
        )

    assert count == 0


async def test_duplicate_registration(auth14_context):
    context = auth14_context
    request = context.registration()

    await context.service.register(request)

    with pytest.raises(RegistrationConflictError):
        await context.service.register(request)

    async with context.factory() as session:
        count = await session.scalar(
            select(func.count()).select_from(User).where(User.email == request.email)
        )

    assert count == 1


async def test_login_creates_independent_session(auth14_context):
    context = auth14_context
    request = context.registration()

    registered = await context.service.register(request)

    logged_in = await context.service.login(
        LoginRequest(
            email=request.email.upper(),
            password=request.password,
        )
    )

    assert logged_in.user.id == registered.user.id

    assert (
        logged_in.tokens.refresh_token.get_secret_value()
        != registered.tokens.refresh_token.get_secret_value()
    )

    async with context.factory() as session:
        tokens = (
            await session.scalars(
                select(RefreshToken).where(RefreshToken.user_id == registered.user.id)
            )
        ).all()

    assert len(tokens) == 2
    assert len({token.family_id for token in tokens}) == 2


async def test_wrong_password_is_rejected(auth14_context):
    context = auth14_context
    request = context.registration()

    registered = await context.service.register(request)

    with pytest.raises(InvalidCredentialsError):
        await context.service.login(
            LoginRequest(
                email=request.email,
                password="incorrect-password",
            )
        )

    async with context.factory() as session:
        count = await session.scalar(
            select(func.count())
            .select_from(RefreshToken)
            .where(RefreshToken.user_id == registered.user.id)
        )

    assert count == 1


async def test_unknown_email_is_rejected(auth14_context):
    context = auth14_context
    request = context.registration()

    with pytest.raises(
        InvalidCredentialsError,
        match="Invalid email or password",
    ):
        await context.service.login(
            LoginRequest(
                email=request.email,
                password=request.password,
            )
        )


async def test_inactive_account_cannot_login(auth14_context):
    context = auth14_context
    request = context.registration()

    registered = await context.service.register(request)

    async with context.factory.begin() as session:
        user = await session.get(User, registered.user.id)
        user.is_active = False

    with pytest.raises(InvalidCredentialsError):
        await context.service.login(
            LoginRequest(
                email=request.email,
                password=request.password,
            )
        )


async def test_refresh_rotates_session(auth14_context):
    context = auth14_context

    registered = await context.service.register(context.registration())

    old_token = registered.tokens.refresh_token.get_secret_value()

    refreshed = await context.service.refresh(RefreshRequest(refresh_token=old_token))

    new_token = refreshed.refresh_token.get_secret_value()

    assert new_token != old_token

    claims = context.jwt.decode_access_token(refreshed.access_token.get_secret_value())

    assert claims.user_id == registered.user.id

    async with context.factory() as session:
        original = await session.scalar(
            select(RefreshToken).where(
                RefreshToken.token_hash == hash_refresh_token(old_token)
            )
        )

        replacement = await session.scalar(
            select(RefreshToken).where(
                RefreshToken.token_hash == hash_refresh_token(new_token)
            )
        )

    assert original.revoked_at is not None
    assert original.replaced_by_id == replacement.id
    assert original.family_id == replacement.family_id
    assert original.expires_at == replacement.expires_at


async def test_refresh_reuse_revocation_is_committed(
    auth14_context,
):
    context = auth14_context

    registered = await context.service.register(context.registration())

    old_token = registered.tokens.refresh_token.get_secret_value()

    refreshed = await context.service.refresh(RefreshRequest(refresh_token=old_token))

    with pytest.raises(InvalidSessionError):
        await context.service.refresh(RefreshRequest(refresh_token=old_token))

    with pytest.raises(InvalidSessionError):
        await context.service.refresh(
            RefreshRequest(refresh_token=refreshed.refresh_token)
        )

    async with context.factory() as session:
        tokens = (
            await session.scalars(
                select(RefreshToken).where(RefreshToken.user_id == registered.user.id)
            )
        ).all()

    assert len(tokens) == 2
    assert all(token.revoked_at is not None for token in tokens)


async def test_logout_is_idempotent_and_blocks_refresh(
    auth14_context,
):
    context = auth14_context

    registered = await context.service.register(context.registration())

    request = LogoutRequest(refresh_token=registered.tokens.refresh_token)

    first = await context.service.logout(request)
    second = await context.service.logout(request)

    assert first == second

    with pytest.raises(InvalidSessionError):
        await context.service.refresh(
            RefreshRequest(refresh_token=registered.tokens.refresh_token)
        )


async def test_logout_preserves_independent_session(
    auth14_context,
):
    context = auth14_context
    request = context.registration()

    first = await context.service.register(request)

    second = await context.service.login(
        LoginRequest(
            email=request.email,
            password=request.password,
        )
    )

    await context.service.logout(
        LogoutRequest(refresh_token=first.tokens.refresh_token)
    )

    refreshed = await context.service.refresh(
        RefreshRequest(refresh_token=second.tokens.refresh_token)
    )

    assert refreshed.refresh_token != second.tokens.refresh_token
