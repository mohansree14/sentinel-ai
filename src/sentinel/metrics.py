"""Prometheus metrics. Workers serve them on SENTINEL_METRICS_PORT (default 9100); the API
mounts process metrics at /metrics.

Each process only updates the metrics for its own stage; unused ones export as zero.
"""

from prometheus_client import Counter, Gauge, Histogram, start_http_server

from sentinel.config import get_settings

EVENTS = Counter("sentinel_events_total", "Log events scored by the detector")
ALERTS = Counter("sentinel_alerts_total", "Alerts published after throttling", ["source"])
TRIAGED = Counter(
    "sentinel_triaged_total", "Alerts triaged by the agent", ["attack_type", "severity", "blocked"]
)
TRIAGE_FAILURES = Counter("sentinel_triage_failures_total", "Alerts whose triage raised")
DEAD_LETTERS = Counter("sentinel_dead_letters_total", "Alerts given up on after retries")
TRIAGE_SECONDS = Histogram(
    "sentinel_triage_seconds",
    "End-to-end agent latency per alert",
    buckets=(0.5, 1, 2, 4, 8, 15, 30, 60),
)
LLM_TOKENS = Counter("sentinel_llm_tokens_total", "LLM tokens used by the agent", ["kind"])
BACKLOG = Gauge("sentinel_alert_backlog", "Alerts waiting for the agent group", ["state"])


def serve() -> None:
    start_http_server(get_settings().metrics_port)
