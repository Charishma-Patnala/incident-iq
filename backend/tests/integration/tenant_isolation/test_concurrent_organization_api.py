from dataclasses import dataclass
from uuid import UUID

import pytest
from app.repositories.user import UserRepository
from concurrency_fixtures import (
    AsyncRendezvous,
    ConcurrentTenantData,
    run_concurrently,
)
from httpx import AsyncClient, Response
from security_fixtures import organization_url

pytestmark = [
    pytest.mark.integration,
    pytest.mark.database,
]


PUBLIC_ORGANIZATION_FIELDS = frozenset(
    {
        "id",
        "name",
        "slug",
        "created_at",
        "updated_at",
    }
)

ERROR_CONTRACTS = {
    401: {
        "detail": {
            "code": "INVALID_ACCESS_TOKEN",
            "message": "Invalid or missing access token",
        }
    },
    403: {
        "detail": {
            "code": "INSUFFICIENT_PERMISSIONS",
            "message": "You do not have permission to perform this action",
        }
    },
    422: {
        "detail": {
            "code": "VALIDATION_ERROR",
            "message": "Request validation failed",
        }
    },
}


@dataclass(frozen=True, slots=True)
class RequestCase:
    identity: str
    organization: str
    expected_status: int


def organization_id_for(
    data: ConcurrentTenantData,
    organization: str,
) -> UUID | str:
    if organization == "unknown":
        return data.unknown_organization_id

    if organization == "invalid":
        return "invalid-organization-identifier"

    return getattr(data, f"organization_{organization}_id")


def headers_for(
    data: ConcurrentTenantData,
    identity: str,
) -> dict[str, str]:
    if identity == "missing":
        return {}

    if identity == "invalid":
        return {"Authorization": "Bearer invalid-access-token"}

    if identity == "unsupported":
        return {"Authorization": "Basic invalid-credentials"}

    return getattr(data, identity).authorization_headers()


def assert_no_store(response: Response) -> None:
    directives = {
        directive.strip().lower()
        for directive in response.headers.get(
            "cache-control",
            "",
        ).split(",")
    }

    assert "no-store" in directives
    assert response.headers.get("pragma", "").lower() == "no-cache"


def assert_response_contract(
    response: Response,
    case: RequestCase,
    data: ConcurrentTenantData,
) -> None:
    assert response.status_code == case.expected_status

    assert response.headers["content-type"].startswith("application/json")

    assert_no_store(response)

    payload = response.json()

    if case.expected_status == 200:
        organization_id = organization_id_for(
            data,
            case.organization,
        )

        assert isinstance(organization_id, UUID)

        assert set(payload) == PUBLIC_ORGANIZATION_FIELDS

        assert payload["id"] == str(organization_id)

        assert payload["name"] == (
            f"Concurrency Test Organization {case.organization.upper()}"
        )

        assert payload["slug"] == (f"concurrency20-{organization_id.hex}")

        assert isinstance(payload["created_at"], str)
        assert isinstance(payload["updated_at"], str)

        return

    assert payload == ERROR_CONTRACTS[case.expected_status]

    if case.expected_status == 401:
        assert response.headers.get("www-authenticate") == "Bearer"


def assert_no_foreign_data(
    response: Response,
    case: RequestCase,
    data: ConcurrentTenantData,
) -> None:
    body = response.text.lower()

    allowed_id = (
        organization_id_for(data, case.organization)
        if case.expected_status == 200
        else None
    )

    for organization_id in data.organization_ids:
        if organization_id != allowed_id:
            assert str(organization_id) not in body
            assert organization_id.hex not in body

    for label in ("a", "b", "c"):
        if case.expected_status != 200 or label != case.organization:
            assert f"concurrency test organization {label}" not in body

    for identity in data.identities:
        assert str(identity.user_id) not in body
        assert identity.user_id.hex not in body

    for membership in data.memberships:
        assert str(membership.id) not in body
        assert membership.id.hex not in body

    assert "password_hash" not in body
    assert "access_token" not in response.json()
    assert "refresh_token" not in response.json()
    assert "traceback" not in body
    assert "select " not in body


def assert_unique_request_ids(
    responses: list[Response],
) -> None:
    request_ids = [response.headers.get("x-request-id") for response in responses]

    assert all(request_ids)
    assert len(set(request_ids)) == len(responses)


async def execute_request(
    client: AsyncClient,
    data: ConcurrentTenantData,
    case: RequestCase,
) -> Response:
    return await client.get(
        organization_url(organization_id_for(data, case.organization)),
        headers=headers_for(data, case.identity),
    )


async def execute_concurrent_requests(
    client: AsyncClient,
    data: ConcurrentTenantData,
    cases: tuple[RequestCase, ...],
) -> list[Response]:
    rendezvous = AsyncRendezvous(len(cases))

    def make_operation(case: RequestCase):
        async def operation() -> Response:
            await rendezvous.wait()

            return await execute_request(
                client,
                data,
                case,
            )

        return operation

    responses = await run_concurrently(*(make_operation(case) for case in cases))

    assert rendezvous.arrived == len(cases)
    assert rendezvous.released

    assert len(responses) == len(cases)

    for case, response in zip(
        cases,
        responses,
        strict=True,
    ):
        assert_response_contract(response, case, data)
        assert_no_foreign_data(response, case, data)

    assert_unique_request_ids(responses)

    return responses


class TestConcurrentAuthorizedAccess:
    @pytest.mark.parametrize(
        ("first", "second"),
        [
            (RequestCase("user_a", "a", 200), RequestCase("user_b", "b", 200)),
            (RequestCase("user_b", "b", 200), RequestCase("user_a", "a", 200)),
            (RequestCase("user_c", "a", 200), RequestCase("user_e", "b", 200)),
            (RequestCase("user_e", "a", 200), RequestCase("user_c", "b", 200)),
            (RequestCase("user_a", "a", 200), RequestCase("user_e", "a", 200)),
            (RequestCase("user_b", "b", 200), RequestCase("user_c", "b", 200)),
            (RequestCase("user_c", "a", 200), RequestCase("user_c", "a", 200)),
            (RequestCase("user_e", "b", 200), RequestCase("user_e", "b", 200)),
        ],
        ids=[
            "different-tenant-admins",
            "reversed-tenant-admins",
            "engineer-and-manager",
            "two-viewers",
            "same-tenant-admin-viewer",
            "same-tenant-admin-second-viewer",
            "same-engineer-identity",
            "same-manager-identity",
        ],
    )
    async def test_authorized_requests(
        self,
        concurrent_security_client,
        concurrent_tenant_data,
        first,
        second,
    ):
        await execute_concurrent_requests(
            concurrent_security_client,
            concurrent_tenant_data,
            (first, second),
        )


class TestConcurrentCrossTenantDenial:
    @pytest.mark.parametrize(
        ("identity", "organization"),
        [
            ("user_a", "b"),
            ("user_b", "a"),
            ("user_a", "c"),
            ("user_b", "c"),
            ("user_c", "c"),
            ("user_e", "c"),
            ("user_d", "a"),
            ("user_d", "b"),
            ("user_f", "a"),
            ("user_f", "b"),
            ("user_a", "unknown"),
            ("user_b", "unknown"),
        ],
    )
    async def test_denied_requests_remain_denied(
        self,
        concurrent_security_client,
        concurrent_tenant_data,
        identity,
        organization,
    ):
        responses = await execute_concurrent_requests(
            concurrent_security_client,
            concurrent_tenant_data,
            (
                RequestCase(identity, organization, 403),
                RequestCase(identity, "unknown", 403),
            ),
        )

        assert responses[0].json() == responses[1].json()

        assert (
            responses[0].headers["cache-control"]
            == responses[1].headers["cache-control"]
        )


class TestConcurrentMixedAuthorization:
    @pytest.mark.parametrize(
        ("allowed", "denied"),
        [
            (RequestCase("user_a", "a", 200), RequestCase("user_b", "a", 403)),
            (RequestCase("user_b", "b", 200), RequestCase("user_a", "b", 403)),
            (RequestCase("user_a", "a", 200), RequestCase("user_a", "b", 403)),
            (RequestCase("user_b", "b", 200), RequestCase("user_b", "a", 403)),
            (RequestCase("user_c", "a", 200), RequestCase("user_d", "a", 403)),
            (RequestCase("user_c", "b", 200), RequestCase("user_f", "b", 403)),
            (RequestCase("user_e", "a", 200), RequestCase("user_e", "c", 403)),
            (RequestCase("user_e", "b", 200), RequestCase("user_e", "unknown", 403)),
            (RequestCase("user_a", "a", 200), RequestCase("user_d", "b", 403)),
            (RequestCase("user_b", "b", 200), RequestCase("user_f", "a", 403)),
            (RequestCase("user_c", "a", 200), RequestCase("user_c", "unknown", 403)),
            (RequestCase("user_e", "b", 200), RequestCase("user_a", "c", 403)),
        ],
    )
    async def test_success_cannot_authorize_other_request(
        self,
        concurrent_security_client,
        concurrent_tenant_data,
        allowed,
        denied,
    ):
        await execute_concurrent_requests(
            concurrent_security_client,
            concurrent_tenant_data,
            (allowed, denied),
        )


class TestConcurrentMultiOrganizationAccess:
    @pytest.mark.parametrize(
        "identity",
        ["user_c", "user_e"],
    )
    @pytest.mark.parametrize(
        "organizations",
        [
            ("a", "b"),
            ("b", "a"),
            ("a", "b", "c"),
            ("b", "a", "unknown"),
        ],
        ids=[
            "a-then-b",
            "b-then-a",
            "with-empty-organization",
            "with-unknown-organization",
        ],
    )
    async def test_same_identity_has_independent_tenant_access(
        self,
        concurrent_security_client,
        concurrent_tenant_data,
        identity,
        organizations,
    ):
        cases = tuple(
            RequestCase(
                identity,
                organization,
                200 if organization in {"a", "b"} else 403,
            )
            for organization in organizations
        )

        await execute_concurrent_requests(
            concurrent_security_client,
            concurrent_tenant_data,
            cases,
        )


class TestConcurrentAuthenticationIsolation:
    @pytest.mark.parametrize(
        "invalid_identity",
        ["missing", "invalid", "unsupported"],
    )
    @pytest.mark.parametrize(
        ("identity", "organization"),
        [
            ("user_a", "a"),
            ("user_b", "b"),
        ],
    )
    async def test_valid_and_invalid_authentication(
        self,
        concurrent_security_client,
        concurrent_tenant_data,
        invalid_identity,
        identity,
        organization,
    ):
        await execute_concurrent_requests(
            concurrent_security_client,
            concurrent_tenant_data,
            (
                RequestCase(identity, organization, 200),
                RequestCase(invalid_identity, organization, 401),
            ),
        )

    @pytest.mark.parametrize(
        ("identity", "organization"),
        [
            ("user_a", "b"),
            ("user_b", "a"),
        ],
    )
    async def test_authentication_and_authorization_errors(
        self,
        concurrent_security_client,
        concurrent_tenant_data,
        identity,
        organization,
    ):
        await execute_concurrent_requests(
            concurrent_security_client,
            concurrent_tenant_data,
            (
                RequestCase(identity, organization, 403),
                RequestCase("missing", organization, 401),
                RequestCase("invalid", organization, 401),
            ),
        )


class TestConcurrentResponseConfidentiality:
    @pytest.mark.parametrize(
        "cases",
        [
            (
                RequestCase("user_a", "a", 200),
                RequestCase("user_b", "b", 200),
                RequestCase("user_d", "a", 403),
                RequestCase("user_f", "b", 403),
            ),
            (
                RequestCase("user_c", "a", 200),
                RequestCase("user_c", "b", 200),
                RequestCase("user_c", "c", 403),
                RequestCase("user_c", "unknown", 403),
            ),
            (
                RequestCase("user_e", "a", 200),
                RequestCase("user_e", "b", 200),
                RequestCase("user_e", "c", 403),
                RequestCase("user_e", "unknown", 403),
            ),
            (
                RequestCase("user_a", "a", 200),
                RequestCase("missing", "a", 401),
                RequestCase("user_b", "a", 403),
                RequestCase("user_a", "invalid", 422),
            ),
            (
                RequestCase("user_b", "b", 200),
                RequestCase("invalid", "b", 401),
                RequestCase("user_a", "b", 403),
                RequestCase("user_b", "invalid", 422),
            ),
            (
                RequestCase("user_a", "b", 403),
                RequestCase("user_b", "a", 403),
                RequestCase("user_d", "c", 403),
                RequestCase("user_f", "unknown", 403),
            ),
        ],
        ids=[
            "mixed-tenant-responses",
            "engineer-viewer-confidentiality",
            "viewer-manager-confidentiality",
            "mixed-status-tenant-a",
            "mixed-status-tenant-b",
            "all-denials",
        ],
    )
    async def test_concurrent_responses_do_not_leak_data(
        self,
        concurrent_security_client,
        concurrent_tenant_data,
        cases,
    ):
        await execute_concurrent_requests(
            concurrent_security_client,
            concurrent_tenant_data,
            cases,
        )


class TestConcurrentAuthorizationOverlap:
    @pytest.mark.parametrize(
        "cases",
        [
            (
                RequestCase("user_a", "a", 200),
                RequestCase("user_b", "b", 200),
            ),
            (
                RequestCase("user_a", "a", 200),
                RequestCase("user_b", "a", 403),
            ),
            (
                RequestCase("user_c", "a", 200),
                RequestCase("user_c", "b", 200),
                RequestCase("user_c", "c", 403),
            ),
            (
                RequestCase("user_a", "a", 200),
                RequestCase("user_b", "b", 200),
                RequestCase("user_d", "a", 403),
                RequestCase("user_f", "b", 403),
            ),
        ],
        ids=[
            "two-authorized-lookups",
            "authorized-and-denied-lookup",
            "same-user-three-tenants",
            "four-independent-lookups",
        ],
    )
    async def test_membership_queries_overlap(
        self,
        concurrent_security_client,
        concurrent_tenant_data,
        monkeypatch,
        cases,
    ):
        data = concurrent_tenant_data

        rendezvous = AsyncRendezvous(len(cases))

        observed_pairs: list[tuple[UUID, UUID]] = []

        original_get_membership = UserRepository.get_membership

        async def synchronized_get_membership(
            repository,
            *,
            user_id,
            organization_id,
        ):
            observed_pairs.append((user_id, organization_id))

            await rendezvous.wait()

            return await original_get_membership(
                repository,
                user_id=user_id,
                organization_id=organization_id,
            )

        monkeypatch.setattr(
            UserRepository,
            "get_membership",
            synchronized_get_membership,
        )

        await execute_concurrent_requests(
            concurrent_security_client,
            data,
            cases,
        )

        expected_pairs = [
            (
                getattr(data, case.identity).user_id,
                organization_id_for(
                    data,
                    case.organization,
                ),
            )
            for case in cases
        ]

        assert rendezvous.arrived == len(cases)
        assert rendezvous.released

        assert sorted(observed_pairs) == sorted(expected_pairs)


class TestConcurrentRequestRecovery:
    @pytest.mark.parametrize(
        ("identity", "organization", "foreign"),
        [
            ("user_a", "a", "b"),
            ("user_b", "b", "a"),
            ("user_c", "a", "c"),
            ("user_c", "b", "unknown"),
            ("user_e", "a", "unknown"),
            ("user_e", "b", "c"),
        ],
    )
    async def test_denials_do_not_contaminate_later_requests(
        self,
        concurrent_security_client,
        concurrent_tenant_data,
        identity,
        organization,
        foreign,
    ):
        client = concurrent_security_client
        data = concurrent_tenant_data

        allowed = RequestCase(
            identity,
            organization,
            200,
        )

        denied = RequestCase(
            identity,
            foreign,
            403,
        )

        before = await execute_request(
            client,
            data,
            allowed,
        )

        assert_response_contract(
            before,
            allowed,
            data,
        )

        concurrent_responses = await execute_concurrent_requests(
            client,
            data,
            (
                allowed,
                denied,
                RequestCase(
                    "missing",
                    organization,
                    401,
                ),
                RequestCase(
                    identity,
                    "invalid",
                    422,
                ),
            ),
        )

        after = await execute_request(
            client,
            data,
            allowed,
        )

        final_denial = await execute_request(
            client,
            data,
            denied,
        )

        assert_response_contract(
            after,
            allowed,
            data,
        )

        assert_response_contract(
            final_denial,
            denied,
            data,
        )

        assert_no_foreign_data(after, allowed, data)
        assert_no_foreign_data(final_denial, denied, data)

        assert before.json() == after.json()

        assert_unique_request_ids(
            [
                before,
                *concurrent_responses,
                after,
                final_denial,
            ]
        )
