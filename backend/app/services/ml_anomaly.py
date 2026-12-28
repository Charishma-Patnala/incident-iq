"""Independent, advisory Isolation Forest evaluation of historical metrics."""

from dataclasses import dataclass

from sklearn.ensemble import IsolationForest

MIN_HISTORY = 30
MAX_HISTORY = 200


@dataclass(frozen=True)
class MLAssessment:
    state: str
    score: float | None
    history_count: int


def evaluate(value: float, history: list[float]) -> MLAssessment:
    """Train an independent model on previous non-statistical-anomaly samples.

    The score is a decision margin (negative means unusual), not a probability
    or a confirmed outage. Model training occurs only in the worker.
    """
    baseline = history[:MAX_HISTORY]
    if len(baseline) < MIN_HISTORY:
        return MLAssessment("learning", None, len(baseline))
    # A constant history supplies no useful variation for this model.
    if min(baseline) == max(baseline):
        return MLAssessment("learning", None, len(baseline))
    model = IsolationForest(
        n_estimators=64, contamination=0.05, random_state=42, n_jobs=1
    )
    model.fit([[number] for number in baseline])
    score = float(model.decision_function([[value]])[0])
    return MLAssessment("outlier" if score < 0 else "normal", score, len(baseline))
