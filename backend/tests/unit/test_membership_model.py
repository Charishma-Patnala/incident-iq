from uuid import uuid4

import pytest
from app.database.base import Base
from app.models import (
    Organization,
    OrganizationMembership,
    User,
)
from sqlalchemy import CheckConstraint, UniqueConstraint
from sqlalchemy import inspect as sa_inspect

pytestmark = pytest.mark.unit


@pytest.fixture
def membership_data():
    return {
        "user_id": uuid4(),
        "organization_id": uuid4(),
        "role": "viewer",
    }


def test_membership_table_name():
    assert OrganizationMembership.__tablename__ == "organization_memberships"


def test_membership_registered_in_metadata():
    assert "organization_memberships" in Base.metadata.tables


def test_membership_columns():
    expected = {
        "id",
        "user_id",
        "organization_id",
        "role",
        "created_at",
    }

    actual = set(OrganizationMembership.__table__.columns.keys())

    assert actual == expected


def test_membership_primary_key():
    assert OrganizationMembership.__table__.c.id.primary_key is True


def test_membership_user_foreign_key():
    foreign_key = next(iter(OrganizationMembership.__table__.c.user_id.foreign_keys))

    assert foreign_key.target_fullname == "users.id"
    assert foreign_key.ondelete == "CASCADE"


def test_membership_organization_foreign_key():
    foreign_key = next(
        iter(OrganizationMembership.__table__.c.organization_id.foreign_keys)
    )

    assert foreign_key.target_fullname == "organizations.id"

    assert foreign_key.ondelete == "CASCADE"


def test_composite_unique_constraint():
    constraints = OrganizationMembership.__table__.constraints

    assert any(
        isinstance(constraint, UniqueConstraint)
        and constraint.name == "uq_memberships_user_organization"
        and list(constraint.columns.keys()) == ["user_id", "organization_id"]
        for constraint in constraints
    )


def test_role_check_constraint():
    constraints = OrganizationMembership.__table__.constraints

    assert any(
        isinstance(constraint, CheckConstraint)
        and constraint.name == "ck_memberships_role"
        for constraint in constraints
    )


def test_organization_index():
    indexes = OrganizationMembership.__table__.indexes

    assert any(
        index.name == "ix_memberships_organization_id"
        and list(index.columns.keys()) == ["organization_id"]
        for index in indexes
    )


@pytest.mark.parametrize(
    "role",
    [
        "admin",
        "manager",
        "engineer",
        "viewer",
    ],
)
def test_supported_roles(membership_data, role):
    membership_data["role"] = role

    membership = OrganizationMembership(**membership_data)

    assert membership.role == role


@pytest.mark.parametrize(
    ("role", "expected"),
    [
        ("ADMIN", "admin"),
        (" Manager ", "manager"),
        ("ENGINEER", "engineer"),
        (" Viewer ", "viewer"),
    ],
)
def test_role_normalization(
    membership_data,
    role,
    expected,
):
    membership_data["role"] = role

    membership = OrganizationMembership(**membership_data)

    assert membership.role == expected


@pytest.mark.parametrize(
    "role",
    [
        "",
        "   ",
        "superuser",
        "owner",
        "invalid-role",
    ],
)
def test_invalid_roles_are_rejected(
    membership_data,
    role,
):
    membership_data["role"] = role

    with pytest.raises(
        ValueError,
        match="Invalid organization role",
    ):
        OrganizationMembership(**membership_data)


def test_role_can_be_updated(membership_data):
    membership = OrganizationMembership(**membership_data)

    membership.role = " ADMIN "

    assert membership.role == "admin"


def test_user_relationship_mapping():
    relationship = sa_inspect(OrganizationMembership).relationships["user"]

    assert relationship.mapper.class_ is User
    assert relationship.back_populates == "memberships"
    assert relationship.lazy == "raise"


def test_organization_relationship_mapping():
    relationship = sa_inspect(OrganizationMembership).relationships["organization"]

    assert relationship.mapper.class_ is Organization
    assert relationship.back_populates == "memberships"
    assert relationship.lazy == "raise"


def test_user_memberships_relationship():
    relationship = sa_inspect(User).relationships["memberships"]

    assert relationship.mapper.class_ is OrganizationMembership

    assert relationship.back_populates == "user"
    assert relationship.uselist is True
    assert relationship.passive_deletes is True


def test_organization_memberships_relationship():
    relationship = sa_inspect(Organization).relationships["memberships"]

    assert relationship.mapper.class_ is OrganizationMembership

    assert relationship.back_populates == "organization"
    assert relationship.uselist is True
    assert relationship.passive_deletes is True


def test_membership_representation(membership_data):
    membership = OrganizationMembership(**membership_data)

    representation = repr(membership)

    assert "OrganizationMembership" in representation
    assert "viewer" in representation
