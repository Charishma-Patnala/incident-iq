import json

import pytest
from app.security.permissions import Permission

pytestmark = pytest.mark.unit


def test_permission_count():
    assert len(Permission) == 9


def test_supported_permission_values():
    assert {permission.value for permission in Permission} == {
        "organization:read",
        "organization:manage_settings",
        "incidents:read",
        "incidents:create",
        "incidents:resolve",
        "incidents:assign",
        "members:read",
        "members:manage",
        "members:assign_role",
    }


@pytest.mark.parametrize(
    "permission",
    list(Permission),
)
def test_permission_naming_convention(permission):
    resource, action = permission.value.split(":")

    assert resource
    assert action
    assert resource == resource.lower()
    assert action == action.lower()
    assert " " not in permission.value


def test_permission_is_string_compatible():
    assert isinstance(Permission.INCIDENT_READ, str)

    assert Permission.INCIDENT_READ == "incidents:read"


def test_permission_json_serialization():
    assert json.dumps(Permission.INCIDENT_CREATE) == '"incidents:create"'


def test_permission_values_are_unique():
    values = [permission.value for permission in Permission.__members__.values()]

    assert len(values) == len(set(values))
