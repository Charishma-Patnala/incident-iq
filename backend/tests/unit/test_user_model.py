import pytest
from app.database.base import Base
from app.models.user import User
from sqlalchemy import UniqueConstraint

pytestmark = pytest.mark.unit


@pytest.fixture
def valid_user_data():
    return {
        "email": "alice@example.com",
        "full_name": "Alice Johnson",
        "password_hash": "unit-test-hash-placeholder",
    }


def test_user_model_table_name():
    assert User.__tablename__ == "users"


def test_user_model_registered_in_metadata():
    assert "users" in Base.metadata.tables


def test_user_model_columns():
    expected_columns = {
        "id",
        "email",
        "full_name",
        "password_hash",
        "is_active",
        "created_at",
        "updated_at",
    }

    actual_columns = set(
        User.__table__.columns.keys()
    )

    assert actual_columns == expected_columns


def test_user_id_is_primary_key():
    assert User.__table__.c.id.primary_key is True


def test_user_email_has_unique_constraint():
    constraints = User.__table__.constraints

    assert any(
        isinstance(constraint, UniqueConstraint)
        and constraint.name == "uq_users_email"
        and list(constraint.columns.keys()) == ["email"]
        for constraint in constraints
    )


@pytest.mark.parametrize(
    ("email", "expected"),
    [
        (
            "ALICE@EXAMPLE.COM",
            "alice@example.com",
        ),
        (
            "  alice@example.com  ",
            "alice@example.com",
        ),
        (
            "  Alice@Example.Com  ",
            "alice@example.com",
        ),
    ],
)
def test_email_normalization(
    valid_user_data,
    email,
    expected,
):
    valid_user_data["email"] = email

    user = User(**valid_user_data)

    assert user.email == expected


@pytest.mark.parametrize(
    "email",
    [
        "",
        "   ",
        "\t\n",
    ],
)
def test_blank_email_is_rejected(
    valid_user_data,
    email,
):
    valid_user_data["email"] = email

    with pytest.raises(
        ValueError,
        match="Email cannot be blank",
    ):
        User(**valid_user_data)


def test_long_email_is_rejected(valid_user_data):
    valid_user_data["email"] = (
        "a" * 255 + "@example.com"
    )

    with pytest.raises(
        ValueError,
        match="Email cannot exceed 254 characters",
    ):
        User(**valid_user_data)


def test_full_name_normalization(valid_user_data):
    valid_user_data["full_name"] = (
        "  Alice Johnson  "
    )

    user = User(**valid_user_data)

    assert user.full_name == "Alice Johnson"


@pytest.mark.parametrize(
    "full_name",
    [
        "",
        "   ",
        "\t\n",
    ],
)
def test_blank_full_name_is_rejected(
    valid_user_data,
    full_name,
):
    valid_user_data["full_name"] = full_name

    with pytest.raises(
        ValueError,
        match="Full name cannot be blank",
    ):
        User(**valid_user_data)


def test_long_full_name_is_rejected(
    valid_user_data,
):
    valid_user_data["full_name"] = "a" * 151

    with pytest.raises(
        ValueError,
        match="Full name cannot exceed 150 characters",
    ):
        User(**valid_user_data)


def test_password_hash_is_stored_without_modification(
    valid_user_data,
):
    user = User(**valid_user_data)

    assert (
        user.password_hash
        == valid_user_data["password_hash"]
    )


def test_user_representation_excludes_sensitive_data(
    valid_user_data,
):
    user = User(**valid_user_data)

    representation = repr(user)

    assert "User" in representation
    assert user.password_hash not in representation
    assert user.email not in representation
    assert user.full_name not in representation


def test_user_can_be_explicitly_inactive(
    valid_user_data,
):
    user = User(
        **valid_user_data,
        is_active=False,
    )

    assert user.is_active is False


def test_email_normalization_on_update(
    valid_user_data,
):
    user = User(**valid_user_data)

    user.email = "  NEW@EXAMPLE.COM  "

    assert user.email == "new@example.com"