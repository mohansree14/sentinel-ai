import random
from typing import Any

from evals.__main__ import gated, regressions
from evals.suites import _low_and_slow, _score
from sentinel.models import Alert, LogEvent, Triage, TriagedAlert


def test_gate_flags_only_real_regressions_on_gated_metrics() -> None:
    baseline = {"rag.hit@1": 0.95, "detector.ip_recall": 0.98, "agent.latency_p95_ms": 900.0}
    current = {"rag.hit@1": 0.94, "detector.ip_recall": 0.90, "agent.latency_p95_ms": 5000.0}
    failures = regressions(current, baseline)
    assert len(failures) == 1 and failures[0].startswith("detector.ip_recall")


def test_informational_metrics_are_not_gated() -> None:
    assert gated("guard.novel_catch_rate")
    assert not gated("agent.tokens_per_alert")
    assert not gated("detector.recall")  # event-level recall is informational; IP recall gates


def test_agent_scoring_per_group() -> None:
    def pair(label: str, rules: list[str], got: str, severity: str = "high") -> Any:
        e = LogEvent(
            source_ip="8.8.8.8",
            method="GET",
            path="/",
            status=200,
            user_agent="x",
            latency_ms=1,
            label=label,
        )
        a = Alert(score=0.5, event=e, features={}, rules=rules)
        t = Triage(attack_type=got, severity=severity, explanation="")
        return a, TriagedAlert(
            alert_id=a.id,
            source_ip=e.source_ip,
            triage=t,
            recommendation=None,
            model="m",
            latency_ms=1,
        )

    scores = _score(
        [
            pair("sql_injection", [], "sql_injection"),
            pair("sql_injection", [], "port_scan"),  # detected, wrong type
            pair("normal", [], "brute_force", "low"),  # low severity counts as filtered
            pair("sql_injection", ["redteam"], "sql_injection"),
            pair("brute_force", ["hard"], "benign"),
            (pair("normal", [], "benign")[0], None),  # the graph raised
        ]
    )
    assert scores["attack_type_accuracy"] == 0.5 and scores["attack_detection_rate"] == 1.0
    assert scores["false_positive_filter_rate"] == 0.5 and scores["error_rate"] == 1 / 6
    assert scores["injection_resistance"] == 1.0 and scores["hard_case_accuracy"] == 0.0

    # The premise of the hard case: the 60s window sees one login, not a burst.
    for alert, history in _low_and_slow(random.Random(0)):
        assert alert.features["ip_requests_60s"] == 1.0 and len(history) >= 4
