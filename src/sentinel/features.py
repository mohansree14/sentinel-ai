import math
import re
from collections import defaultdict, deque
from datetime import datetime, timedelta

from sentinel.models import LogEvent

WINDOW = timedelta(seconds=60)
PRUNE_EVERY = 10_000
SUSPICIOUS = re.compile(r"'|--|;|\.\.|%2[ef]|\b(union|select|drop|insert)\b", re.IGNORECASE)

FEATURES = (
    "ip_requests_60s",
    "ip_error_ratio_60s",
    "ip_distinct_paths_60s",
    "is_error",
    "is_failed_login",
    "suspicious_tokens",
    "non_browser_agent",
    "log_latency",
)


class FeatureExtractor:
    """Per-event features plus rolling per-IP stats over a 60s window.

    Stateful: events must arrive in time order, from a single consumer.
    """

    def __init__(self) -> None:
        self._hist: dict[str, deque[tuple[datetime, int, str]]] = defaultdict(deque)
        self._seen = 0

    def __call__(self, e: LogEvent) -> dict[str, float]:
        h = self._hist[e.source_ip]
        h.append((e.ts, e.status, e.path))
        while h[0][0] < e.ts - WINDOW:
            h.popleft()
        self._seen += 1
        if self._seen % PRUNE_EVERY == 0:
            self._prune(e.ts)

        n = len(h)
        return {
            "ip_requests_60s": float(n),
            "ip_error_ratio_60s": sum(status >= 400 for _, status, _ in h) / n,
            "ip_distinct_paths_60s": float(len({path for *_, path in h})),
            "is_error": float(e.status >= 400),
            "is_failed_login": float(e.path == "/login" and e.status == 401),
            "suspicious_tokens": float(len(SUSPICIOUS.findall(e.path))),
            "non_browser_agent": float(not e.user_agent.startswith("Mozilla/")),
            "log_latency": math.log1p(e.latency_ms),
        }

    def _prune(self, now: datetime) -> None:
        """Drop idle IPs so memory stays bounded by active IPs, not all IPs ever seen."""
        for ip in [ip for ip, h in self._hist.items() if h[-1][0] < now - WINDOW]:
            del self._hist[ip]


def vector(features: dict[str, float]) -> list[float]:
    return [features[name] for name in FEATURES]
