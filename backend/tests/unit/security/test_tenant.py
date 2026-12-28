"""Unit tests for tenant context and ownership security helpers."""

from dataclasses import FrozenInstanceError
from uuid import UUID, uuid4

import pytest
from app.security.authorization import AuthorizationContext
from app.security.exceptions import SecurityError, TenantIsolationError
from app.security.roles import Role
from app.security.tenant import (
    belongs_to_tenant,
    get_tenant_id,
    require_tenant_ownership,
    validate_tenant_context,
)

pytestmark = pytest.mark.unit


@pytest.fixture
def tenant_context() -> AuthorizationContext:
    """Return a valid organization-scoped authorization context."""
    return AuthorizationContext(
        user_id=uuid4(),
        organization_id=uuid4(),
        membership_id=uuid4(),
        role=Role.ADMIN,
    )


@pytest.fixture
def foreign_organization_id() -> UUID:
    """Return an independent organization identifier."""
    return uuid4()


# ============================================================
# GROUP 1: Tenant isolation exception contract
# ============================================================


class TestTenantIsolationError:
    """Verify the tenant isolation exception contract."""

    def test_inherits_security_error(self):
        assert isinstance(TenantIsolationError(), SecurityError)

    def test_inherits_exception(self):
        assert isinstance(TenantIsolationError(), Exception)

    def test_generic_exception_message(self):
        assert str(TenantIsolationError()) == "Tenant isolation validation failed"

    def test_exception_can_be_raised_and_caught(self):
        with pytest.raises(TenantIsolationError):
            raise TenantIsolationError()

    def test_exception_can_be_caught_as_security_error(self):
        with pytest.raises(SecurityError):
            raise TenantIsolationError()


# ============================================================
# GROUP 2: Valid tenant context validation
# ============================================================


class TestValidateTenantContext:
    """Verify valid and invalid authorization contexts."""

    def test_accepts_valid_context(self, tenant_context):
        result = validate_tenant_context(tenant_context)

        assert isinstance(result, AuthorizationContext)

    def test_returns_original_context(self, tenant_context):
        result = validate_tenant_context(tenant_context)

        assert result is tenant_context

    def test_preserves_user_id(self, tenant_context):
        result = validate_tenant_context(tenant_context)

        assert result.user_id == tenant_context.user_id

    def test_preserves_organization_id(self, tenant_context):
        result = validate_tenant_context(tenant_context)

        assert result.organization_id == tenant_context.organization_id

    def test_preserves_membership_id(self, tenant_context):
        result = validate_tenant_context(tenant_context)

        assert result.membership_id == tenant_context.membership_id

    def test_preserves_role(self, tenant_context):
        result = validate_tenant_context(tenant_context)

        assert result.role is tenant_context.role

    def test_preserves_permissions(self, tenant_context):
        result = validate_tenant_context(tenant_context)

        assert result.permissions == tenant_context.permissions

    @pytest.mark.parametrize("role", list(Role))
    def test_accepts_all_supported_roles(self, role):
        context = AuthorizationContext(
            user_id=uuid4(),
            organization_id=uuid4(),
            membership_id=uuid4(),
            role=role,
        )

        assert validate_tenant_context(context) is context

    @pytest.mark.parametrize(
        "invalid_context",
        [
            None,
            "",
            "invalid-context",
            0,
            123,
            1.5,
            True,
            False,
            [],
            {},
            (),
            set(),
            b"context",
            uuid4(),
            object(),
        ],
    )
    def test_rejects_invalid_context_types(self, invalid_context):
        with pytest.raises(TenantIsolationError):
            validate_tenant_context(invalid_context)

    def test_rejects_dictionary_with_context_fields(
        self,
        tenant_context,
    ):
        fake_context = {
            "user_id": tenant_context.user_id,
            "organization_id": tenant_context.organization_id,
            "membership_id": tenant_context.membership_id,
            "role": tenant_context.role,
        }

        with pytest.raises(TenantIsolationError):
            validate_tenant_context(fake_context)

    def test_rejects_untrusted_context_like_object(
        self,
        tenant_context,
    ):
        class FakeContext:
            organization_id = tenant_context.organization_id

        with pytest.raises(TenantIsolationError):
            validate_tenant_context(FakeContext())

    @pytest.mark.parametrize(
        "invalid_organization_id",
        [
            None,
            "",
            "invalid-uuid",
            123,
            True,
            {},
            [],
        ],
    )
    def test_rejects_corrupted_context_organization_id(
        self,
        tenant_context,
        invalid_organization_id,
    ):
        # Deliberately bypass the frozen dataclass restriction
        # to simulate an invalid internal context.
        object.__setattr__(
            tenant_context,
            "organization_id",
            invalid_organization_id,
        )

        with pytest.raises(TenantIsolationError):
            validate_tenant_context(tenant_context)

    def test_rejects_corrupted_string_uuid(self, tenant_context):
        organization_id = str(tenant_context.organization_id)

        object.__setattr__(
            tenant_context,
            "organization_id",
            organization_id,
        )

        with pytest.raises(TenantIsolationError):
            validate_tenant_context(tenant_context)

    def test_context_remains_frozen(self, tenant_context):
        validated = validate_tenant_context(tenant_context)

        with pytest.raises(FrozenInstanceError):
            validated.organization_id = uuid4()


# ============================================================
# GROUP 3: Tenant identifier extraction
# ============================================================


class TestGetTenantId:
    """Verify extraction of the authorized tenant identifier."""

    def test_returns_organization_uuid(self, tenant_context):
        result = get_tenant_id(tenant_context)

        assert isinstance(result, UUID)

    def test_returns_correct_organization_id(self, tenant_context):
        assert get_tenant_id(tenant_context) == tenant_context.organization_id

    def test_does_not_return_user_id(self, tenant_context):
        assert get_tenant_id(tenant_context) != tenant_context.user_id

    def test_does_not_return_membership_id(self, tenant_context):
        assert get_tenant_id(tenant_context) != tenant_context.membership_id

    @pytest.mark.parametrize(
        "invalid_context",
        [
            None,
            {},
            [],
            "invalid",
            uuid4(),
        ],
    )
    def test_rejects_invalid_context(self, invalid_context):
        with pytest.raises(TenantIsolationError):
            get_tenant_id(invalid_context)

    def test_rejects_corrupted_organization_id(self, tenant_context):
        object.__setattr__(
            tenant_context,
            "organization_id",
            None,
        )

        with pytest.raises(TenantIsolationError):
            get_tenant_id(tenant_context)

    def test_repeated_calls_return_same_identifier(
        self,
        tenant_context,
    ):
        first = get_tenant_id(tenant_context)
        second = get_tenant_id(tenant_context)

        assert first == second


# ============================================================
# GROUP 4: Tenant ownership comparison
# ============================================================


class TestBelongsToTenant:
    """Verify tenant ownership comparison behavior."""

    def test_accepts_matching_organization(self, tenant_context):
        assert (
            belongs_to_tenant(
                tenant_context,
                tenant_context.organization_id,
            )
            is True
        )

    def test_rejects_foreign_organization(
        self,
        tenant_context,
        foreign_organization_id,
    ):
        assert (
            belongs_to_tenant(
                tenant_context,
                foreign_organization_id,
            )
            is False
        )

    def test_rejects_user_id_as_organization_id(
        self,
        tenant_context,
    ):
        assert (
            belongs_to_tenant(
                tenant_context,
                tenant_context.user_id,
            )
            is False
        )

    def test_rejects_membership_id_as_organization_id(
        self,
        tenant_context,
    ):
        assert (
            belongs_to_tenant(
                tenant_context,
                tenant_context.membership_id,
            )
            is False
        )

    def test_accepts_equivalent_uuid_instance(
        self,
        tenant_context,
    ):
        equivalent_uuid = UUID(str(tenant_context.organization_id))

        assert (
            belongs_to_tenant(
                tenant_context,
                equivalent_uuid,
            )
            is True
        )

    def test_rejects_matching_uuid_as_string(
        self,
        tenant_context,
    ):
        assert (
            belongs_to_tenant(
                tenant_context,
                str(tenant_context.organization_id),
            )
            is False
        )

    @pytest.mark.parametrize(
        "invalid_resource_id",
        [
            None,
            "",
            "invalid-uuid",
            0,
            123,
            1.5,
            True,
            False,
            [],
            {},
            (),
            b"uuid",
            object(),
        ],
    )
    def test_rejects_invalid_resource_id_types(
        self,
        tenant_context,
        invalid_resource_id,
    ):
        assert (
            belongs_to_tenant(
                tenant_context,
                invalid_resource_id,
            )
            is False
        )

    @pytest.mark.parametrize(
        "invalid_context",
        [
            None,
            {},
            [],
            "invalid",
        ],
    )
    def test_invalid_context_raises_security_error(
        self,
        invalid_context,
    ):
        with pytest.raises(TenantIsolationError):
            belongs_to_tenant(
                invalid_context,
                uuid4(),
            )

    def test_invalid_context_rejected_before_resource_validation(
        self,
    ):
        with pytest.raises(TenantIsolationError):
            belongs_to_tenant(None, None)

    @pytest.mark.parametrize("role", list(Role))
    def test_ownership_comparison_independent_of_role(
        self,
        role,
    ):
        context = AuthorizationContext(
            user_id=uuid4(),
            organization_id=uuid4(),
            membership_id=uuid4(),
            role=role,
        )

        assert (
            belongs_to_tenant(
                context,
                context.organization_id,
            )
            is True
        )

    @pytest.mark.parametrize("role", list(Role))
    def test_foreign_ownership_rejected_for_every_role(
        self,
        role,
    ):
        context = AuthorizationContext(
            user_id=uuid4(),
            organization_id=uuid4(),
            membership_id=uuid4(),
            role=role,
        )

        assert belongs_to_tenant(context, uuid4()) is False


# ============================================================
# GROUP 5: Mandatory tenant ownership enforcement
# ============================================================


class TestRequireTenantOwnership:
    """Verify fail-closed tenant ownership enforcement."""

    def test_matching_ownership_succeeds(
        self,
        tenant_context,
    ):
        require_tenant_ownership(
            tenant_context,
            tenant_context.organization_id,
        )

    def test_matching_ownership_returns_none(
        self,
        tenant_context,
    ):
        result = require_tenant_ownership(
            tenant_context,
            tenant_context.organization_id,
        )

        assert result is None

    def test_foreign_ownership_raises_security_error(
        self,
        tenant_context,
        foreign_organization_id,
    ):
        with pytest.raises(TenantIsolationError):
            require_tenant_ownership(
                tenant_context,
                foreign_organization_id,
            )

    def test_foreign_ownership_error_message_is_generic(
        self,
        tenant_context,
        foreign_organization_id,
    ):
        with pytest.raises(TenantIsolationError) as exc_info:
            require_tenant_ownership(
                tenant_context,
                foreign_organization_id,
            )

        assert str(exc_info.value) == "Tenant isolation validation failed"

    def test_error_excludes_tenant_identifiers(
        self,
        tenant_context,
        foreign_organization_id,
    ):
        with pytest.raises(TenantIsolationError) as exc_info:
            require_tenant_ownership(
                tenant_context,
                foreign_organization_id,
            )

        message = str(exc_info.value)

        assert str(tenant_context.organization_id) not in message
        assert str(foreign_organization_id) not in message

    @pytest.mark.parametrize(
        "invalid_resource_id",
        [
            None,
            "",
            "invalid-uuid",
            0,
            123,
            True,
            False,
            [],
            {},
            (),
            b"uuid",
        ],
    )
    def test_invalid_resource_id_raises_security_error(
        self,
        tenant_context,
        invalid_resource_id,
    ):
        with pytest.raises(TenantIsolationError):
            require_tenant_ownership(
                tenant_context,
                invalid_resource_id,
            )

    def test_matching_uuid_string_is_rejected(
        self,
        tenant_context,
    ):
        with pytest.raises(TenantIsolationError):
            require_tenant_ownership(
                tenant_context,
                str(tenant_context.organization_id),
            )

    @pytest.mark.parametrize(
        "invalid_context",
        [
            None,
            {},
            [],
            "invalid",
        ],
    )
    def test_invalid_context_raises_security_error(
        self,
        invalid_context,
    ):
        with pytest.raises(TenantIsolationError):
            require_tenant_ownership(
                invalid_context,
                uuid4(),
            )

    @pytest.mark.parametrize("role", list(Role))
    def test_all_roles_accept_own_organization(
        self,
        role,
    ):
        context = AuthorizationContext(
            user_id=uuid4(),
            organization_id=uuid4(),
            membership_id=uuid4(),
            role=role,
        )

        assert (
            require_tenant_ownership(
                context,
                context.organization_id,
            )
            is None
        )

    @pytest.mark.parametrize("role", list(Role))
    def test_no_role_bypasses_tenant_ownership(
        self,
        role,
    ):
        context = AuthorizationContext(
            user_id=uuid4(),
            organization_id=uuid4(),
            membership_id=uuid4(),
            role=role,
        )

        with pytest.raises(TenantIsolationError):
            require_tenant_ownership(
                context,
                uuid4(),
            )


# ============================================================
# GROUP 6: Independent tenant contexts
# ============================================================


class TestIndependentTenantContexts:
    """Verify that tenant scopes remain independent."""

    @pytest.fixture
    def contexts(self):
        user_id = uuid4()

        context_a = AuthorizationContext(
            user_id=user_id,
            organization_id=uuid4(),
            membership_id=uuid4(),
            role=Role.ADMIN,
        )

        context_b = AuthorizationContext(
            user_id=user_id,
            organization_id=uuid4(),
            membership_id=uuid4(),
            role=Role.VIEWER,
        )

        return context_a, context_b

    def test_same_user_has_independent_tenant_ids(
        self,
        contexts,
    ):
        context_a, context_b = contexts

        assert context_a.user_id == context_b.user_id
        assert get_tenant_id(context_a) != get_tenant_id(context_b)

    def test_same_user_has_independent_memberships(
        self,
        contexts,
    ):
        context_a, context_b = contexts

        assert context_a.membership_id != context_b.membership_id

    def test_same_user_has_independent_roles(
        self,
        contexts,
    ):
        context_a, context_b = contexts

        assert context_a.role is Role.ADMIN
        assert context_b.role is Role.VIEWER

    def test_context_a_accepts_own_organization(
        self,
        contexts,
    ):
        context_a, _ = contexts

        assert belongs_to_tenant(
            context_a,
            context_a.organization_id,
        )

    def test_context_b_accepts_own_organization(
        self,
        contexts,
    ):
        _, context_b = contexts

        assert belongs_to_tenant(
            context_b,
            context_b.organization_id,
        )

    def test_context_a_rejects_context_b_organization(
        self,
        contexts,
    ):
        context_a, context_b = contexts

        assert not belongs_to_tenant(
            context_a,
            context_b.organization_id,
        )

    def test_context_b_rejects_context_a_organization(
        self,
        contexts,
    ):
        context_a, context_b = contexts

        assert not belongs_to_tenant(
            context_b,
            context_a.organization_id,
        )

    def test_admin_role_does_not_bypass_foreign_tenant(
        self,
        contexts,
    ):
        context_a, context_b = contexts

        with pytest.raises(TenantIsolationError):
            require_tenant_ownership(
                context_a,
                context_b.organization_id,
            )

    def test_sequential_context_usage_preserves_scope(
        self,
        contexts,
    ):
        context_a, context_b = contexts

        first_a = get_tenant_id(context_a)
        tenant_b = get_tenant_id(context_b)
        second_a = get_tenant_id(context_a)

        assert first_a == second_a
        assert first_a != tenant_b

    def test_failed_ownership_check_does_not_modify_context(
        self,
        contexts,
    ):
        context_a, context_b = contexts

        original_id = context_a.organization_id
        original_role = context_a.role
        original_permissions = context_a.permissions

        with pytest.raises(TenantIsolationError):
            require_tenant_ownership(
                context_a,
                context_b.organization_id,
            )

        assert context_a.organization_id == original_id
        assert context_a.role is original_role
        assert context_a.permissions == original_permissions
