import hashlib
from datetime import UTC, datetime, timedelta, timezone
from uuid import uuid4

import pytest
from app.database.base import Base
from app.models import RefreshToken, User
from sqlalchemy import CheckConstraint, UniqueConstraint, inspect

pytestmark = pytest.mark.unit

NOW = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)


@pytest.fixture
def token_data():
    return {
        "user_id": uuid4(),
        "family_id": uuid4(),
        "token_hash": hashlib.sha256(b"unit-test-refresh-token").hexdigest(),
        "created_at": NOW,
        "expires_at": NOW + timedelta(days=7),
    }


@pytest.fixture
def token(token_data):
    return RefreshToken(**token_data)


def test_table_name():
    assert RefreshToken.__tablename__ == "refresh_tokens"


def test_registered_in_metadata():
    assert "refresh_tokens" in Base.metadata.tables


def test_model_columns():
    assert set(RefreshToken.__table__.columns.keys()) == {
        "id",
        "user_id",
        "token_hash",
        "family_id",
        "created_at",
        "expires_at",
        "revoked_at",
        "replaced_by_id",
    }


def test_primary_key():
    assert RefreshToken.__table__.c.id.primary_key


def test_user_foreign_key():
    foreign_key = next(iter(RefreshToken.__table__.c.user_id.foreign_keys))

    assert foreign_key.target_fullname == "users.id"
    assert foreign_key.ondelete == "CASCADE"


def test_replacement_foreign_key():
    foreign_key = next(iter(RefreshToken.__table__.c.replaced_by_id.foreign_keys))

    assert foreign_key.target_fullname == "refresh_tokens.id"
    assert foreign_key.ondelete == "SET NULL"


def test_unique_constraints():
    constraints = {
        constraint.name
        for constraint in RefreshToken.__table__.constraints
        if isinstance(constraint, UniqueConstraint)
    }

    assert constraints == {
        "uq_refresh_tokens_token_hash",
        "uq_refresh_tokens_replaced_by_id",
    }


def test_check_constraints():
    constraints = {
        constraint.name
        for constraint in RefreshToken.__table__.constraints
        if isinstance(constraint, CheckConstraint)
    }

    assert constraints == {
        "ck_refresh_tokens_hash_format",
        "ck_refresh_tokens_expiration",
        "ck_refresh_tokens_revocation",
        "ck_refresh_tokens_replacement_requires_revocation",
        "ck_refresh_tokens_no_self_replacement",
    }


def test_indexes():
    indexes = {index.name for index in RefreshToken.__table__.indexes}

    assert indexes == {
        "ix_refresh_tokens_user_id",
        "ix_refresh_tokens_family_id",
        "ix_refresh_tokens_expires_at",
    }


def test_user_relationship():
    relationship = inspect(RefreshToken).relationships["user"]

    assert relationship.mapper.class_ is User
    assert relationship.back_populates == "refresh_tokens"
    assert relationship.lazy == "raise"


def test_user_refresh_tokens_relationship():
    relationship = inspect(User).relationships["refresh_tokens"]

    assert relationship.mapper.class_ is RefreshToken
    assert relationship.back_populates == "user"
    assert relationship.passive_deletes is True
    assert relationship.lazy == "raise"


def test_valid_token_hash(token):
    assert len(token.token_hash) == 64


@pytest.mark.parametrize(
    "invalid_hash",
    [
        "",
        "short-hash",
        "a" * 63,
        "a" * 65,
        "A" * 64,
        "z" * 64,
        " " * 64,
        None,
        123,
    ],
)
def test_invalid_token_hash(token_data, invalid_hash):
    token_data["token_hash"] = invalid_hash

    with pytest.raises(ValueError, match="Token hash"):
        RefreshToken(**token_data)


def test_hash_update_validation(token):
    with pytest.raises(ValueError, match="Token hash"):
        token.token_hash = "invalid"


@pytest.mark.parametrize(
    "field",
    ["created_at", "expires_at", "revoked_at"],
)
def test_naive_timestamp_is_rejected(token_data, field):
    token_data[field] = datetime(2026, 1, 1)

    with pytest.raises(ValueError, match="timezone-aware"):
        RefreshToken(**token_data)


@pytest.mark.parametrize(
    "field",
    ["created_at", "expires_at", "revoked_at"],
)
def test_invalid_timestamp_type(token_data, field):
    token_data[field] = "invalid"

    with pytest.raises(ValueError, match="must be a datetime"):
        RefreshToken(**token_data)


def test_timestamp_is_normalized_to_utc(token_data):
    offset = timezone(timedelta(hours=5, minutes=30))

    token_data["expires_at"] = datetime(2026, 1, 8, 17, 30, tzinfo=offset)

    token = RefreshToken(**token_data)

    assert token.expires_at.tzinfo is UTC
    assert token.expires_at == NOW + timedelta(days=7)


def test_nullable_revocation_timestamp(token):
    token.revoked_at = None

    assert token.revoked_at is None


def test_new_token_is_not_revoked(token):
    assert token.is_revoked is False


def test_token_is_not_expired_before_expiration(token):
    assert token.is_expired(NOW) is False


def test_token_is_expired_at_exact_expiration(token):
    assert token.is_expired(token.expires_at) is True


def test_token_is_expired_after_expiration(token):
    assert token.is_expired(token.expires_at + timedelta(seconds=1)) is True


def test_expiration_uses_current_time(token):
    token.expires_at = datetime.now(UTC) - timedelta(days=1)

    assert token.is_expired() is True


def test_expiration_rejects_naive_current_time(token):
    with pytest.raises(ValueError, match="timezone-aware"):
        token.is_expired(datetime(2026, 1, 1))


def test_token_is_active(token):
    assert token.is_active(NOW) is True


def test_expired_token_is_inactive(token):
    assert token.is_active(token.expires_at) is False


def test_revoke_token(token):
    token.revoke(NOW + timedelta(minutes=1))

    assert token.is_revoked is True


def test_revoked_token_is_inactive(token):
    token.revoke(NOW)

    assert token.is_active(NOW) is False


def test_revocation_is_idempotent(token):
    first_revocation = NOW + timedelta(minutes=1)

    token.revoke(first_revocation)
    token.revoke(NOW + timedelta(minutes=2))

    assert token.revoked_at == first_revocation


def test_revocation_uses_current_time(token):
    before = datetime.now(UTC)

    token.revoke()

    after = datetime.now(UTC)

    assert before <= token.revoked_at <= after


def test_representation_excludes_token_hash(token):
    representation = repr(token)

    assert "RefreshToken" in representation
    assert token.token_hash not in representation


def test_family_id_is_preserved(token_data):
    token = RefreshToken(**token_data)

    assert token.family_id == token_data["family_id"]


def test_replacement_is_optional(token):
    assert token.replaced_by_id is None


def test_replacement_can_be_assigned(token):
    replacement_id = uuid4()

    token.revoke(NOW)
    token.replaced_by_id = replacement_id

    assert token.replaced_by_id == replacement_id
