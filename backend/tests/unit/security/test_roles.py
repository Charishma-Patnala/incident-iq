import json

import pytest
from app.security.roles import (
    DEFAULT_ROLE,
    Role,
    normalize_role,
)

pytestmark = pytest.mark.unit


def test_supported_role_values():
    assert {role.value for role in Role} == {
        "admin",
        "manager",
        "engineer",
        "viewer",
    }


def test_role_is_string_compatible():
    assert isinstance(Role.ADMIN, str)
    assert Role.ADMIN == "admin"


def test_default_role_is_viewer():
    assert DEFAULT_ROLE is Role.VIEWER


@pytest.mark.parametrize("role", list(Role))
def test_normalize_supported_roles(role):
    assert normalize_role(role.value) is role


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("ADMIN", Role.ADMIN),
        (" Manager ", Role.MANAGER),
        ("ENGINEER", Role.ENGINEER),
        (" Viewer ", Role.VIEWER),
    ],
)
def test_normalize_role_values(value, expected):
    assert normalize_role(value) is expected


@pytest.mark.parametrize(
    "value",
    [
        "",
        "   ",
        "superuser",
        "owner",
        None,
        123,
    ],
)
def test_invalid_role_is_rejected(value):
    with pytest.raises(
        ValueError,
        match="Invalid organization role",
    ):
        normalize_role(value)


def test_normalize_existing_enum():
    assert normalize_role(Role.ADMIN) is Role.ADMIN


def test_role_json_serialization():
    assert json.dumps(Role.ENGINEER) == '"engineer"'
