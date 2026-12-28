"""Explainable, deterministic triage suggestions; no external AI API calls."""

from app.schemas.incident import IncidentAdvice, Severity


def recommend(title: str, description: str, severity: Severity) -> IncidentAdvice:
    text = f"{title} {description}".lower()
    if any(
        term in text
        for term in ("outage", "data loss", "breach", "all users", "unavailable")
    ):
        category = "Availability or security"
        suggested = Severity.CRITICAL
        steps = [
            "Confirm scope and affected services.",
            "Page the service owner and assess customer impact.",
        ]
    elif any(
        term in text
        for term in ("timeout", "latency", "slow", "500", "error rate", "database")
    ):
        category = "Performance or dependency"
        suggested = Severity.HIGH
        steps = [
            "Inspect recent deployments and dependency health.",
            "Compare latency and errors with baseline metrics.",
        ]
    else:
        category = "General operational issue"
        suggested = Severity.MEDIUM
        steps = [
            "Reproduce the reported issue and collect evidence.",
            "Review recent service changes.",
        ]
    order = [Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]
    return IncidentAdvice(
        method="keyword_rules_v1",
        suggested_severity=max(suggested, severity, key=order.index),
        category=category,
        recommendations=steps
        + [
            "Record findings on the incident timeline and "
            "verify recovery before resolving."
        ],
    )
