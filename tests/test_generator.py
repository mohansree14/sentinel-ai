import random

from sentinel.generator import next_events


def test_traffic_mix() -> None:
    rng = random.Random(0)
    events = [e for _ in range(2000) for e in next_events(rng)]
    labels = {e.label for e in events}
    attacks = [e for e in events if e.label != "normal"]

    assert labels == {
        "normal",
        "brute_force",
        "sql_injection",
        "path_traversal",
        "port_scan",
        "prompt_injection",
    }
    assert 0.05 < len(attacks) / len(events) < 0.6  # bursts inflate the event-level share
    assert all(e.status == 401 and e.path == "/login" for e in attacks if e.label == "brute_force")


def test_attack_burst_shares_one_ip() -> None:
    rng = random.Random(1)
    for _ in range(500):
        burst = next_events(rng)
        assert len({e.source_ip for e in burst}) == 1
