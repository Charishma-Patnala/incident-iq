"""All resource access is scoped to a verified organization context."""

from uuid import UUID

from app.models.incident import Incident, IncidentEvent, Service
from app.models.membership import OrganizationMembership
from app.models.user import User
from app.repositories.tenant import TenantScopedRepository
from sqlalchemy import func, select


class IncidentRepository(TenantScopedRepository):
    async def services(self, limit: int = 100, offset: int = 0) -> list[Service]:
        rows = await self._session.scalars(
            select(Service)
            .where(self._tenant_predicate(Service.organization_id))
            .order_by(Service.name, Service.id)
            .limit(limit)
            .offset(offset)
        )
        return list(rows)

    async def service(self, resource_id: UUID) -> Service | None:
        return await self._session.scalar(
            select(Service).where(
                self._tenant_predicate(Service.organization_id),
                Service.id == resource_id,
            )
        )

    async def incidents(
        self, limit: int, offset: int, status: str | None, severity: str | None
    ) -> list[Incident]:
        statement = select(Incident).where(
            self._tenant_predicate(Incident.organization_id)
        )
        if status is not None:
            statement = statement.where(Incident.status == status)
        if severity is not None:
            statement = statement.where(Incident.severity == severity)
        rows = await self._session.scalars(
            statement.order_by(Incident.created_at.desc(), Incident.id)
            .limit(limit)
            .offset(offset)
        )
        return list(rows)

    async def incident(
        self, resource_id: UUID, *, lock: bool = False
    ) -> Incident | None:
        statement = (
            select(Incident)
            .where(
                self._tenant_predicate(Incident.organization_id),
                Incident.id == resource_id,
            )
            .execution_options(populate_existing=True)
        )
        if lock:
            statement = statement.with_for_update()
        result = await self._session.scalar(statement)
        if result is not None:
            self._require_ownership(result.organization_id)
        return result

    async def active_member(self, user_id: UUID) -> bool:
        return (
            await self._session.scalar(
                select(OrganizationMembership.id)
                .join(User, User.id == OrganizationMembership.user_id)
                .where(
                    self._tenant_predicate(OrganizationMembership.organization_id),
                    OrganizationMembership.user_id == user_id,
                    User.is_active.is_(True),
                )
            )
            is not None
        )

    def event(self, incident: Incident, action: str, detail: str) -> None:
        self._require_ownership(incident.organization_id)
        self._session.add(
            IncidentEvent(
                organization_id=self.organization_id,
                incident_id=incident.id,
                actor_id=self._context.user_id,
                action=action,
                detail=detail,
            )
        )

    async def timeline(
        self, incident_id: UUID, limit: int, offset: int
    ) -> list[IncidentEvent]:
        rows = await self._session.scalars(
            select(IncidentEvent)
            .where(
                self._tenant_predicate(IncidentEvent.organization_id),
                IncidentEvent.incident_id == incident_id,
            )
            .order_by(IncidentEvent.created_at, IncidentEvent.id)
            .limit(limit)
            .offset(offset)
        )
        return list(rows)

    async def summary(self) -> dict[str, int]:
        rows = await self._session.execute(
            select(Incident.status, func.count())
            .where(self._tenant_predicate(Incident.organization_id))
            .group_by(Incident.status)
        )
        counts = dict(rows.all())
        critical = await self._session.scalar(
            select(func.count())
            .select_from(Incident)
            .where(
                self._tenant_predicate(Incident.organization_id),
                Incident.severity == "critical",
                Incident.status != "resolved",
            )
        )
        services = await self._session.scalar(
            select(func.count())
            .select_from(Service)
            .where(self._tenant_predicate(Service.organization_id))
        )
        return {
            "open": counts.get("open", 0),
            "investigating": counts.get("investigating", 0),
            "resolved": counts.get("resolved", 0),
            "critical": critical or 0,
            "services": services or 0,
        }
