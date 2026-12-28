"""Process incident delivery jobs independently of the API."""

import argparse
import asyncio
import hmac
from datetime import UTC, datetime, timedelta

import structlog
from app.core.config import settings
from app.core.logging_config import configure_logging
from app.database.session import AsyncSessionLocal, engine
from app.models.incident import IncidentEvent
from app.models.notification import NotificationDelivery
from app.services.notifications import DeliveryError, deliver, destinations, fingerprint
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

logger = structlog.get_logger()
BACKOFF_SECONDS = (10, 30, 120, 600)


async def process_one(session: AsyncSession) -> bool:
    job = await session.scalar(
        select(NotificationDelivery)
        .where(
            NotificationDelivery.state == "pending",
            NotificationDelivery.next_attempt_at <= func.now(),
        )
        .order_by(NotificationDelivery.next_attempt_at, NotificationDelivery.id)
        .limit(1)
        .with_for_update(skip_locked=True)
    )
    if job is None:
        await session.rollback()
        return False
    event = await session.scalar(
        select(IncidentEvent).where(
            IncidentEvent.organization_id == job.organization_id,
            IncidentEvent.id == job.event_id,
        )
    )
    destination = destinations(job.organization_id).get(job.channel)
    if not destination or not hmac.compare_digest(
        job.route_fingerprint, fingerprint(job.channel, destination)
    ):
        job.state, job.error_code = "skipped", "route_changed"
    elif event is None:
        job.state, job.error_code = "skipped", "event_missing"
    else:
        job.attempts += 1
        try:
            await asyncio.to_thread(deliver, job.channel, destination, event)
        except DeliveryError as exc:
            job.error_code = exc.code
            if not exc.retryable or job.attempts >= 5:
                job.state = "failed"
            else:
                job.next_attempt_at = datetime.now(UTC) + timedelta(
                    seconds=BACKOFF_SECONDS[job.attempts - 1]
                )
        else:
            job.state, job.error_code = "sent", None
    if job.state != "pending":
        job.finished_at = datetime.now(UTC)
    job_id, state = str(job.id), job.state
    await session.commit()
    logger.info("notification_delivery_processed", job_id=job_id, state=state)
    return True


async def run(once: bool) -> None:
    if settings.app_env == "testing":
        raise RuntimeError("Worker tests must inject a dedicated test session")
    configure_logging()
    logger.info("notification_worker_started")
    delay = 1
    try:
        while True:
            try:
                async with AsyncSessionLocal() as session:
                    processed = await process_one(session)
                delay = 1
                if once and not processed:
                    return
                await asyncio.sleep(0.05 if processed else 2)
            except Exception as exc:
                logger.error(
                    "notification_worker_retry", exception_type=type(exc).__name__
                )
                if once:
                    raise
                await asyncio.sleep(delay)
                delay = min(delay * 2, 30)
    finally:
        await engine.dispose()
        logger.info("notification_worker_stopped")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--once", action="store_true", help="Drain currently due jobs and exit"
    )
    try:
        asyncio.run(run(parser.parse_args().once))
    except KeyboardInterrupt:
        pass
