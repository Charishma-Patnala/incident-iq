from app.services.ml_anomaly import evaluate


def test_worker_waits_for_sufficient_variable_history():
    assert evaluate(300, [100] * 29).state == "learning"
    assert evaluate(300, [100] * 40).state == "learning"


def test_isolation_forest_reports_unusual_values():
    history = [90 + i % 21 for i in range(70)]
    assessment = evaluate(400, history)
    assert assessment.state == "outlier"
    assert assessment.score < 0
    assert assessment.history_count == 70
    assert evaluate(100, history).state == "normal"
