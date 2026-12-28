"""Organization onboarding and membership management."""

from typing import Annotated
from uuid import UUID

from app.api.dependencies.authorization import require_permission
from app.api.dependencies.current_user import (
    CurrentUserDatabaseDependency,
    CurrentUserDependency,
)
from app.api.v1.endpoints.incidents import no_store
from app.core.exception_handlers import NO_STORE_HEADERS
from app.models.membership import OrganizationMembership
from app.models.organization import Organization
from app.models.user import User
from app.schemas.base import RequestSchema, ResponseSchema
from app.schemas.organization import OrganizationResponse
from app.security.authorization import AuthorizationContext
from app.security.permissions import Permission
from app.security.roles import Role
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import EmailStr, StringConstraints
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

router = APIRouter(tags=["Workspaces"], dependencies=[Depends(no_store)])
Name = Annotated[
    str, StringConstraints(strip_whitespace=True, min_length=1, max_length=150)
]
Slug = Annotated[
    str, StringConstraints(pattern=r"^[a-z0-9]+(?:-[a-z0-9]+)*$", max_length=100)
]
MemberRead = Annotated[
    AuthorizationContext, Depends(require_permission(Permission.MEMBER_READ))
]
MemberManage = Annotated[
    AuthorizationContext, Depends(require_permission(Permission.MEMBER_MANAGE))
]


class WorkspaceCreate(RequestSchema):
    name: Name
    slug: Slug


class WorkspaceResponse(OrganizationResponse):
    role: Role


class MemberCreate(RequestSchema):
    email: EmailStr
    role: Role = Role.VIEWER


class MemberResponse(ResponseSchema):
    id: UUID
    user_id: UUID
    full_name: str
    email: EmailStr
    role: Role
    is_active: bool


@router.get("", response_model=list[WorkspaceResponse])
async def list_workspaces(
    user: CurrentUserDependency,
    session: CurrentUserDatabaseDependency,
    limit: Annotated[int, Query(ge=1, le=100)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
):
    result = await session.execute(
        select(Organization, OrganizationMembership.role)
        .join(
            OrganizationMembership,
            OrganizationMembership.organization_id == Organization.id,
        )
        .where(OrganizationMembership.user_id == user.id)
        .order_by(Organization.name, Organization.id)
        .limit(limit)
        .offset(offset)
    )
    return [
        WorkspaceResponse(
            **OrganizationResponse.model_validate(org).model_dump(), role=role
        )
        for org, role in result.all()
    ]


@router.post("", response_model=WorkspaceResponse, status_code=201)
async def create_workspace(
    body: WorkspaceCreate,
    user: CurrentUserDependency,
    session: CurrentUserDatabaseDependency,
):
    organization = Organization(**body.model_dump())
    session.add(organization)
    try:
        await session.flush()
        session.add(
            OrganizationMembership(
                user_id=user.id, organization_id=organization.id, role=Role.ADMIN
            )
        )
        await session.flush()
        await session.refresh(organization)
        result = WorkspaceResponse(
            **OrganizationResponse.model_validate(organization).model_dump(),
            role=Role.ADMIN,
        )
        await session.commit()
    except IntegrityError:
        await session.rollback()
        raise HTTPException(
            409, "Workspace could not be created", headers=NO_STORE_HEADERS
        ) from None
    return result


def member_response(membership, user):
    return MemberResponse(
        id=membership.id,
        user_id=user.id,
        full_name=user.full_name,
        email=user.email,
        role=membership.role,
        is_active=user.is_active,
    )


@router.get("/{organization_id}/members", response_model=list[MemberResponse])
async def list_members(
    context: MemberRead,
    session: CurrentUserDatabaseDependency,
    limit: Annotated[int, Query(ge=1, le=100)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
):
    result = await session.execute(
        select(OrganizationMembership, User)
        .join(User, User.id == OrganizationMembership.user_id)
        .where(OrganizationMembership.organization_id == context.organization_id)
        .order_by(User.full_name, User.id)
        .limit(limit)
        .offset(offset)
    )
    return [member_response(membership, user) for membership, user in result.all()]


@router.post(
    "/{organization_id}/members", response_model=MemberResponse, status_code=201
)
async def add_member(
    body: MemberCreate, context: MemberManage, session: CurrentUserDatabaseDependency
):
    user = await session.scalar(
        select(User).where(User.email == body.email.lower(), User.is_active.is_(True))
    )
    if user is None:
        raise HTTPException(
            404, "Active registered user not found", headers=NO_STORE_HEADERS
        )
    membership = OrganizationMembership(
        user_id=user.id, organization_id=context.organization_id, role=body.role
    )
    session.add(membership)
    try:
        await session.flush()
        result = member_response(membership, user)
        await session.commit()
    except IntegrityError:
        await session.rollback()
        raise HTTPException(
            409, "Membership could not be created", headers=NO_STORE_HEADERS
        ) from None
    return result
