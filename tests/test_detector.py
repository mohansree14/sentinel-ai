from sentinel.detector import evaluate, train


def test_detector_catches_attackers_on_held_out_traffic() -> None:
    metrics = evaluate(train(ticks=5_000), ticks=2_000)
    assert metrics["ip_recall"] >= 0.9
    assert metrics["precision"] >= 0.8
