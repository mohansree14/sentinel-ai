from evals.__main__ import gated, regressions


def test_gate_flags_only_real_regressions_on_gated_metrics() -> None:
    baseline = {"rag.hit@1": 0.95, "detector.ip_recall": 0.98, "agent.latency_p95_ms": 900.0}
    current = {"rag.hit@1": 0.94, "detector.ip_recall": 0.90, "agent.latency_p95_ms": 5000.0}
    failures = regressions(current, baseline)
    assert len(failures) == 1 and failures[0].startswith("detector.ip_recall")


def test_informational_metrics_are_not_gated() -> None:
    assert gated("guard.novel_catch_rate")
    assert not gated("agent.tokens_per_alert")
    assert not gated("detector.recall")  # event-level recall is informational; IP recall gates
