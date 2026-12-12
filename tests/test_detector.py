from sentinel.detector import TRAVERSAL, evaluate, train


def test_detector_catches_attackers_on_held_out_traffic() -> None:
    metrics = evaluate(train(ticks=5_000), ticks=2_000)
    assert metrics["ip_recall"] >= 0.9
    assert metrics["precision"] >= 0.8


def test_traversal_rule_matches_raw_and_encoded_but_not_dotted_names() -> None:
    hits = ["/static/../../etc/passwd", "/f?p=..%2F..%2Fwin.ini", "/f?p=%2e%2e%2fetc", "/a\\..\\b"]
    misses = ["/products/v1.2..3", "/docs/readme.md", "/search?q=wait..."]
    assert all(TRAVERSAL.search(p) for p in hits)
    assert not any(TRAVERSAL.search(p) for p in misses)
