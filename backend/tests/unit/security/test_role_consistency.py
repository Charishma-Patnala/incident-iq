import re
from uuid import uuid4

import pytest
from app.models import OrganizationMembership
from app.security.permissions import Permission
from app.security.rbac import (
    ROLE_PERMISSIONS,
    has_permission,
)
from app.security.roles import DEFAULT_ROLE, Role
from sqlalchemy import CheckConstraint

pytestmark = pytest.mark.unit


def test_database_role_constraint_matches_enum():
    constraint = next(
        constraint
        for constraint in (OrganizationMembership.__table__.constraints)
        if isinstance(constraint, CheckConstraint)
        and constraint.name == "ck_memberships_role"
    )

    constraint_sql = str(constraint.sqltext)

    database_roles = set(re.findall(r"'([^']+)'", constraint_sql))

    application_roles = {role.value for role in Role}

    assert database_roles == application_roles


def test_membership_python_default_matches_default_role():
    role_column = OrganizationMembership.__table__.c.role

    assert role_column.default.arg == DEFAULT_ROLE.value


def test_membership_server_default_matches_default_role():
    role_column = OrganizationMembership.__table__.c.role

    assert str(role_column.server_default.arg) == f"'{DEFAULT_ROLE.value}'"


def test_policy_contains_all_database_roles():
    assert {role.value for role in ROLE_PERMISSIONS} == {role.value for role in Role}


@pytest.mark.parametrize("role", list(Role))
def test_membership_accepts_role_enum(role):
    membership = OrganizationMembership(
        user_id=uuid4(),
        organization_id=uuid4(),
        role=role,
    )

    assert membership.role == role.value


def test_membership_role_can_be_used_for_authorization():
    membership = OrganizationMembership(
        user_id=uuid4(),
        organization_id=uuid4(),
        role=Role.ENGINEER,
    )

    assert has_permission(
        membership.role,
        Permission.INCIDENT_CREATE,
    )

    assert not has_permission(
        membership.role,
        Permission.MEMBER_MANAGE,
    )


def test_membership_role_update_changes_policy_result():
    membership = OrganizationMembership(
        user_id=uuid4(),
        organization_id=uuid4(),
        role=Role.VIEWER,
    )

    assert not has_permission(
        membership.role,
        Permission.INCIDENT_CREATE,
    )

    membership.role = Role.ENGINEER

    assert has_permission(
        membership.role,
        Permission.INCIDENT_CREATE,
    )
