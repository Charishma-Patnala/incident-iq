import asyncio

import pytest
from app.models.refresh_token import RefreshToken
from app.models.user import User
from app.repositories.user import UserRepository
from app.schemas.auth import (
    AuthResponse,
    LoginRequest,
    LogoutRequest,
    RefreshRequest,
    TokenResponse,
)
from app.services.exceptions import (
    InvalidCredentialsError,
    InvalidSessionError,
    RegistrationConflictError,
)
from pwdlib import PasswordHash
from pwdlib.hashers.argon2 import Argon2Hasher
from sqlalchemy import func, select

pytestmark = [
    pytest.mark.integration,
    pytest.mark.database,
]

TIMEOUT = 15


async def count_sessions(context, user_id):
    async with context.factory() as session:
        return await session.scalar(
            select(func.count())
            .select_from(RefreshToken)
            .where(RefreshToken.user_id == user_id)
        )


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


@pytest.mark.parametrize("workers", [2, 8])
async def test_concurrent_duplicate_registration(
    auth14_context,
    workers,
):
    context = auth14_context
    request = context.registration()

    barrier = asyncio.Barrier(workers)

    async def register():
        await barrier.wait()
        return await context.service.register(request)

    results = await asyncio.wait_for(
        asyncio.gather(
            *(register() for _ in range(workers)),
            return_exceptions=True,
        ),
        timeout=TIMEOUT,
    )

    successes = [result for result in results if isinstance(result, AuthResponse)]

    conflicts = [
        result for result in results if isinstance(result, RegistrationConflictError)
    ]

    assert len(successes) == 1
    assert len(conflicts) == workers - 1

    assert (
        await count_sessions(
            context,
            successes[0].user.id,
        )
        == 1
    )

    async with context.factory() as session:
        count = await session.scalar(
            select(func.count()).select_from(User).where(User.email == request.email)
        )

    assert count == 1


@pytest.mark.parametrize("workers", [2, 8])
async def test_concurrent_valid_logins(
    auth14_context,
    workers,
):
    context = auth14_context
    request = context.registration()

    registered = await context.service.register(request)

    login = LoginRequest(
        email=request.email,
        password=request.password,
    )

    barrier = asyncio.Barrier(workers)

    async def authenticate():
        await barrier.wait()
        return await context.service.login(login)

    responses = await asyncio.wait_for(
        asyncio.gather(*(authenticate() for _ in range(workers))),
        timeout=TIMEOUT,
    )

    assert all(response.user.id == registered.user.id for response in responses)

    assert (
        len(
            {response.tokens.refresh_token.get_secret_value() for response in responses}
        )
        == workers
    )

    assert (
        await count_sessions(
            context,
            registered.user.id,
        )
        == workers + 1
    )


async def test_concurrent_password_rehash(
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

    barrier = asyncio.Barrier(2)

    original_verify = context.passwords.verify_and_update_async

    async def synchronized_verify(password, password_hash):
        result = await original_verify(
            password,
            password_hash,
        )

        if password_hash == legacy_hash:
            await barrier.wait()

        return result

    monkeypatch.setattr(
        context.passwords,
        "verify_and_update_async",
        synchronized_verify,
    )

    login = LoginRequest(
        email=request.email,
        password=request.password,
    )

    responses = await asyncio.wait_for(
        asyncio.gather(
            context.service.login(login),
            context.service.login(login),
        ),
        timeout=TIMEOUT,
    )

    assert len(responses) == 2

    async with context.factory() as session:
        user = await session.get(User, registered.user.id)
        current_hash = user.password_hash

    assert current_hash != legacy_hash

    verification = await original_verify(
        request.password.get_secret_value(),
        current_hash,
    )

    assert verification.verified
    assert verification.updated_hash is None

    assert (
        await count_sessions(
            context,
            registered.user.id,
        )
        == 3
    )


@pytest.mark.parametrize(
    "mutation",
    [
        "password_change",
        "deactivate",
        "delete",
    ],
)
async def test_credential_change_during_verification(
    auth14_context,
    monkeypatch,
    mutation,
):
    context = auth14_context
    request = context.registration()

    registered = await context.service.register(request)

    verified = asyncio.Event()
    resume = asyncio.Event()

    original_verify = context.passwords.verify_and_update_async

    async def paused_verification(password, password_hash):
        result = await original_verify(
            password,
            password_hash,
        )

        verified.set()
        await resume.wait()

        return result

    monkeypatch.setattr(
        context.passwords,
        "verify_and_update_async",
        paused_verification,
    )

    login_task = asyncio.create_task(
        context.service.login(
            LoginRequest(
                email=request.email,
                password=request.password,
            )
        )
    )

    try:
        await asyncio.wait_for(
            verified.wait(),
            timeout=TIMEOUT,
        )

        if mutation == "password_change":
            new_hash = await context.passwords.hash_password_async(
                "replacement-password-123"
            )

            async with context.factory.begin() as session:
                repository = UserRepository(session)

                assert await repository.update_password_hash(
                    registered.user.id,
                    password_hash=new_hash,
                )

        elif mutation == "deactivate":
            async with context.factory.begin() as session:
                repository = UserRepository(session)

                assert await repository.set_active(
                    registered.user.id,
                    is_active=False,
                )

        else:
            async with context.factory.begin() as session:
                user = await session.get(
                    User,
                    registered.user.id,
                )

                await session.delete(user)

        resume.set()

        with pytest.raises(InvalidCredentialsError):
            await asyncio.wait_for(
                login_task,
                timeout=TIMEOUT,
            )

        expected = 0 if mutation == "delete" else 1

        assert (
            await count_sessions(
                context,
                registered.user.id,
            )
            == expected
        )

    finally:
        resume.set()

        if not login_task.done():
            login_task.cancel()

        await asyncio.gather(
            login_task,
            return_exceptions=True,
        )


async def test_concurrent_refresh_reuse_revokes_family(
    auth14_context,
):
    context = auth14_context

    registered = await context.service.register(context.registration())

    request = RefreshRequest(refresh_token=registered.tokens.refresh_token)

    barrier = asyncio.Barrier(2)

    async def refresh():
        await barrier.wait()
        return await context.service.refresh(request)

    results = await asyncio.wait_for(
        asyncio.gather(
            refresh(),
            refresh(),
            return_exceptions=True,
        ),
        timeout=TIMEOUT,
    )

    successes = [result for result in results if isinstance(result, TokenResponse)]

    failures = [result for result in results if isinstance(result, InvalidSessionError)]

    assert len(successes) == 1
    assert len(failures) == 1

    with pytest.raises(InvalidSessionError):
        await context.service.refresh(
            RefreshRequest(refresh_token=successes[0].refresh_token)
        )

    async with context.factory() as session:
        tokens = (
            await session.scalars(
                select(RefreshToken).where(RefreshToken.user_id == registered.user.id)
            )
        ).all()

    assert len(tokens) == 2
    assert all(token.revoked_at is not None for token in tokens)


async def test_concurrent_refresh_and_logout(
    auth14_context,
):
    context = auth14_context

    registered = await context.service.register(context.registration())

    raw_token = registered.tokens.refresh_token

    barrier = asyncio.Barrier(2)

    async def refresh():
        await barrier.wait()

        try:
            return await context.service.refresh(
                RefreshRequest(refresh_token=raw_token)
            )
        except InvalidSessionError:
            return None

    async def logout():
        await barrier.wait()

        return await context.service.logout(LogoutRequest(refresh_token=raw_token))

    refresh_result, logout_result = await asyncio.wait_for(
        asyncio.gather(
            refresh(),
            logout(),
        ),
        timeout=TIMEOUT,
    )

    assert logout_result.message == "Successfully logged out"

    if refresh_result is not None:
        with pytest.raises(InvalidSessionError):
            await context.service.refresh(
                RefreshRequest(refresh_token=refresh_result.refresh_token)
            )

    async with context.factory() as session:
        tokens = (
            await session.scalars(
                select(RefreshToken).where(RefreshToken.user_id == registered.user.id)
            )
        ).all()

    assert tokens
    assert all(token.revoked_at is not None for token in tokens)
