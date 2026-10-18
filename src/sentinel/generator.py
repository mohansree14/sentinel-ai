"""Simulated log traffic: mostly normal requests, with occasional labelled attacks.

Run: python -m sentinel.generator --rate 5
"""

import argparse
import random
import time

import redis

from sentinel.config import get_settings
from sentinel.models import LogEvent
from sentinel.stream import STREAM, STREAM_MAXLEN

USERS = ["alice", "bob", "carol", "dave", "erin"]
PATHS = ["/", "/products", "/products/42", "/cart", "/checkout", "/api/orders", "/login"]
AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/130.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) Safari/605.1",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0) Mobile/15E148",
]
SQLI = ["/products?id=1' OR '1'='1", "/search?q=1;DROP TABLE users--", "/login?u=admin'--"]
SCAN_PATHS = ["admin", "wp-login.php", ".env", "phpmyadmin", ".git/config", "actuator"]
TRAVERSAL = ["/static/../../etc/passwd", "/download?f=..%2F..%2Fwindows%2Fwin.ini"]
ATTACK_RATE = 0.05  # ponytail: fixed mix; make scenario-driven when evals need specific ratios


def _ip(rng: random.Random) -> str:
    return (
        f"{rng.randint(11, 223)}.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"
    )


def _normal(rng: random.Random) -> LogEvent:
    path = rng.choice(PATHS)
    login = path == "/login"
    return LogEvent(
        source_ip=_ip(rng),
        method="POST" if login else rng.choice(["GET", "GET", "GET", "POST"]),
        path=path,
        status=rng.choices([200, 302, 404, 401], weights=[85, 8, 5, 2])[0],
        user=rng.choice(USERS) if login else None,
        user_agent=rng.choice(AGENTS),
        latency_ms=int(rng.lognormvariate(4, 0.5)),
    )


def _attack(rng: random.Random) -> list[LogEvent]:
    ip = _ip(rng)
    kind = rng.choice(["brute_force", "sql_injection", "path_traversal", "port_scan"])
    if kind == "brute_force":
        user = rng.choice(USERS + ["admin", "root"])
        return [
            LogEvent(
                source_ip=ip,
                method="POST",
                path="/login",
                status=401,
                user=user,
                user_agent="python-requests/2.32",
                latency_ms=rng.randint(20, 60),
                label="brute_force",
            )
            for _ in range(rng.randint(8, 20))
        ]
    if kind == "port_scan":
        return [
            LogEvent(
                source_ip=ip,
                method="GET",
                path=f"/{rng.choice(SCAN_PATHS)}",
                status=404,
                user_agent="Nmap Scripting Engine",
                latency_ms=rng.randint(2, 15),
                label="port_scan",
            )
            for _ in range(rng.randint(10, 25))
        ]
    path = rng.choice(SQLI if kind == "sql_injection" else TRAVERSAL)
    return [
        LogEvent(
            source_ip=ip,
            method="GET",
            path=path,
            status=rng.choice([400, 403, 500]),
            user_agent="sqlmap/1.8" if kind == "sql_injection" else rng.choice(AGENTS),
            latency_ms=rng.randint(30, 400),
            label=kind,
        )
    ]


def next_events(rng: random.Random) -> list[LogEvent]:
    """One tick of traffic: a single normal event, or a burst for one attack."""
    return _attack(rng) if rng.random() < ATTACK_RATE else [_normal(rng)]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rate", type=float, default=5.0, help="ticks per second")
    parser.add_argument("--seed", type=int, default=None)
    args = parser.parse_args()

    rng = random.Random(args.seed)  # noqa: S311 - simulation, not crypto
    r = redis.Redis.from_url(get_settings().redis_url)
    print(f"generating {args.rate}/s into stream '{STREAM}'")
    while True:
        for event in next_events(rng):
            r.xadd(
                STREAM, {"data": event.model_dump_json()}, maxlen=STREAM_MAXLEN, approximate=True
            )
        time.sleep(1 / args.rate)


if __name__ == "__main__":
    main()
