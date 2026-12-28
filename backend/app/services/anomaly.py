"""Explainable upper-tail anomaly detection from prior metric samples."""

from dataclasses import dataclass
from statistics import mean, pstdev

from app.schemas.metric import MetricType


@dataclass(frozen=True)
class Assessment:
    baseline_count: int
    baseline_mean: float | None
    threshold: float | None
    is_anomaly: bool


def assess(metric: MetricType, value: float, history: list[float]) -> Assessment:
    """Use at most 20 previous observations; require five to establish a baseline.

    The minimum deviation avoids alerts from tiny changes to constant signals.
    This is a statistical baseline, not a trained ML model.
    """
    baseline = history[:20]
    if len(baseline) < 5:
        return Assessment(len(baseline), None, None, False)

    average = mean(baseline)
    floor = 10 if metric == MetricType.LATENCY else 2
    threshold = average + max(3 * pstdev(baseline), average * 0.15, floor)
    return Assessment(len(baseline), average, threshold, value > threshold)
