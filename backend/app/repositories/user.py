from uuid import UUID

from app.models.membership import OrganizationMembership
from app.models.user import User
from app.repositories.exceptions import DuplicateEmailError
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

UNIQUE_VIOLATION_SQLSTATE = "23505"
USER_EMAIL_CONSTRAINT = "uq_users_email"
MAX_EMAIL_LENGTH = 254
MAX_PASSWORD_HASH_LENGTH = 255


def normalize_user_email(email: str) -> str:
    """Normalize an email for database persistence and lookup."""
    if not isinstance(email, str):
        raise TypeError("Email must be a string")

    normalized_email = email.strip().lower()

    if not normalized_email:
        raise ValueError("Email must not be empty")

    if len(normalized_email) > MAX_EMAIL_LENGTH:
        raise ValueError("Email exceeds maximum length")

    if "\x00" in normalized_email:
        raise ValueError("Email contains an invalid character")

    return normalized_email


def validate_password_hash(password_hash: str) -> None:
    """Validate the basic storage requirements of a password hash."""
    if not isinstance(password_hash, str):
        raise TypeError("Password hash must be a string")

    if not password_hash.strip():
        raise ValueError("Password hash must not be empty")

    if len(password_hash) > MAX_PASSWORD_HASH_LENGTH:
        raise ValueError("Password hash exceeds maximum length")

    if "\x00" in password_hash:
        raise ValueError("Password hash contains an invalid character")


def is_duplicate_email_error(error: IntegrityError) -> bool:
    """Identify the PostgreSQL users.email uniqueness violation."""
    current = error.orig
    visited: set[int] = set()
    sqlstate = None
    constraint_name = None

    while current is not None and id(current) not in visited:
        visited.add(id(current))

        if sqlstate is None:
            sqlstate = getattr(current, "sqlstate", None) or getattr(
                current, "pgcode", None
            )

        if constraint_name is None:
            constraint_name = getattr(
                current,
                "constraint_name",
                None,
            )

            if constraint_name is None:
                diagnostic = getattr(current, "diag", None)
                constraint_name = getattr(
                    diagnostic,
                    "constraint_name",
                    None,
                )

        if sqlstate is not None and constraint_name is not None:
            break

        current = getattr(current, "__cause__", None)

    return (
        sqlstate == UNIQUE_VIOLATION_SQLSTATE
        and constraint_name == USER_EMAIL_CONSTRAINT
    )


class UserRepository:
    """Asynchronous persistence operations for IncidentIQ users.

    The caller owns the database transaction. Repository methods
    may flush changes but never commit the outer transaction.
    """

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def get_by_id(self, user_id: UUID) -> User | None:
        """Retrieve a user by primary key."""
        statement = (
            select(User)
            .where(User.id == user_id)
            .execution_options(populate_existing=True)
        )

        result = await self._session.execute(statement)

        return result.scalar_one_or_none()

    async def get_by_email(self, email: str) -> User | None:
        """Retrieve a user by normalized email."""
        normalized_email = normalize_user_email(email)

        statement = (
            select(User)
            .where(User.email == normalized_email)
            .execution_options(populate_existing=True)
        )

        result = await self._session.execute(statement)

        return result.scalar_one_or_none()

    async def get_by_id_for_update(
        self,
        user_id: UUID,
    ) -> User | None:
        """Lock a user row until the caller ends the transaction."""
        statement = (
            select(User)
            .where(User.id == user_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )

        result = await self._session.execute(statement)

        return result.scalar_one_or_none()

    async def get_active_by_id(
        self,
        user_id: UUID,
    ) -> User | None:
        """Retrieve an active user by primary key."""
        statement = (
            select(User)
            .where(
                User.id == user_id,
                User.is_active.is_(True),
            )
            .execution_options(populate_existing=True)
        )

        result = await self._session.execute(statement)

        return result.scalar_one_or_none()

    async def email_exists(self, email: str) -> bool:
        """Check whether a normalized email exists."""
        normalized_email = normalize_user_email(email)

        statement = select(
            select(User.id).where(User.email == normalized_email).exists()
        )

        result = await self._session.execute(statement)

        return bool(result.scalar_one())

    async def create(
        self,
        *,
        email: str,
        full_name: str,
        password_hash: str,
    ) -> User:
        """Create a user without committing the outer transaction."""
        normalized_email = normalize_user_email(email)
        validate_password_hash(password_hash)

        user = User(
            email=normalized_email,
            full_name=full_name,
            password_hash=password_hash,
            is_active=True,
        )

        # Flush unrelated pending changes outside the exception
        # translation block. begin_nested() also performs a flush.
        await self._session.flush()

        try:
            async with self._session.begin_nested():
                self._session.add(user)

                await self._session.flush()

        except IntegrityError as error:
            if is_duplicate_email_error(error):
                raise DuplicateEmailError() from None

            raise

        return user

    async def set_active(
        self,
        user_id: UUID,
        *,
        is_active: bool,
    ) -> bool:
        """Change account status under a user-row lock."""
        if type(is_active) is not bool:
            raise TypeError("Account status must be a boolean")

        user = await self.get_by_id_for_update(user_id)

        if user is None:
            return False

        if user.is_active != is_active:
            user.is_active = is_active

            await self._session.flush()

        return True

    async def update_password_hash(
        self,
        user_id: UUID,
        *,
        password_hash: str,
    ) -> bool:
        """Replace a password hash under a user-row lock."""
        validate_password_hash(password_hash)

        user = await self.get_by_id_for_update(user_id)

        if user is None:
            return False

        user.password_hash = password_hash

        await self._session.flush()

        return True

    async def compare_and_set_password_hash(
        self,
        user_id: UUID,
        *,
        expected_hash: str,
        new_hash: str,
    ) -> bool:
        """Replace a hash only if its current value matches."""
        validate_password_hash(expected_hash)
        validate_password_hash(new_hash)

        statement = (
            update(User)
            .where(
                User.id == user_id,
                User.password_hash == expected_hash,
                User.is_active.is_(True),
            )
            .values(password_hash=new_hash)
            .returning(User.id)
            .execution_options(synchronize_session="fetch")
        )

        result = await self._session.execute(statement)

        return result.scalar_one_or_none() is not None

    async def get_membership(
        self,
        *,
        user_id: UUID,
        organization_id: UUID,
    ) -> OrganizationMembership | None:
        """Retrieve a membership scoped to one organization."""
        statement = (
            select(OrganizationMembership)
            .where(
                OrganizationMembership.user_id == user_id,
                OrganizationMembership.organization_id == organization_id,
            )
            .execution_options(populate_existing=True)
        )

        result = await self._session.execute(statement)

        return result.scalar_one_or_none()

    async def list_memberships(
        self,
        user_id: UUID,
    ) -> list[OrganizationMembership]:
        """Retrieve all memberships belonging to one user."""
        statement = (
            select(OrganizationMembership)
            .where(OrganizationMembership.user_id == user_id)
            .order_by(
                OrganizationMembership.created_at,
                OrganizationMembership.id,
            )
            .execution_options(populate_existing=True)
        )

        result = await self._session.execute(statement)

        return list(result.scalars().all())
