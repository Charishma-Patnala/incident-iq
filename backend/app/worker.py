"""Durable PostgreSQL-backed metric evaluation worker; run separately from API."""

import argparse
import asyncio

import structlog
from app.core.config import settings
from app.core.logging_config import configure_logging
from app.database.session import AsyncSessionLocal, engine
from app.models.metric import MetricSample
from app.services.ml_anomaly import MAX_HISTORY, evaluate
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

logger = structlog.get_logger()


async def evaluate_one(session: AsyncSession) -> bool:
    # A crash rolls back both the claim and the result. Multiple workers can
    # safely process different samples, without a separate volatile queue.
    sample = await session.scalar(
        select(MetricSample)
        .where(MetricSample.ml_state == "pending")
        .order_by(MetricSample.created_at, MetricSample.id)
        .limit(1)
        .with_for_update(skip_locked=True)
    )
    if sample is None:
        await session.rollback()
        return False
    history = list(
        await session.scalars(
            select(MetricSample.value)
            .where(
                MetricSample.organization_id == sample.organization_id,
                MetricSample.service_id == sample.service_id,
                MetricSample.metric == sample.metric,
                MetricSample.created_at < sample.created_at,
                MetricSample.is_anomaly.is_(False),
            )
            .order_by(MetricSample.created_at.desc(), MetricSample.id.desc())
            .limit(MAX_HISTORY)
        )
    )
    try:
        assessment = await asyncio.to_thread(evaluate, sample.value, history)
    except (ValueError, ArithmeticError):
        sample.ml_state = "failed"
        sample.ml_history_count = len(history)
        logger.warning("metric_evaluation_failed", sample_id=str(sample.id))
    else:
        sample.ml_state = assessment.state
        sample.ml_score = assessment.score
        sample.ml_history_count = assessment.history_count
    await session.commit()
    return True


async def run(once: bool) -> None:
    # Prevent accidental use of the development engine by a test process.
    if settings.app_env == "testing":
        raise RuntimeError("Worker tests must inject a dedicated test session")
    configure_logging()
    logger.info("metric_worker_started")
    delay = 1
    try:
        while True:
            try:
                async with AsyncSessionLocal() as session:
                    processed = await evaluate_one(session)
                delay = 1
                if not processed and once:
                    return
                await asyncio.sleep(0.05 if processed else 2)
            except Exception as exc:
                logger.error("metric_worker_retry", exception_type=type(exc).__name__)
                if once:
                    raise
                await asyncio.sleep(delay)
                delay = min(delay * 2, 30)
    finally:
        await engine.dispose()
        logger.info("metric_worker_stopped")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--once", action="store_true", help="Drain queued samples and exit"
    )
    args = parser.parse_args()
    try:
        asyncio.run(run(args.once))
    except KeyboardInterrupt:
        pass
