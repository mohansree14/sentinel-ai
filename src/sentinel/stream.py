LOGS = "logs"
ALERTS = "alerts"
TRIAGED = "triaged"
DEAD_LETTERS = "alerts_dead"  # alerts whose triage kept failing; inspect and replay
STREAMS = (LOGS, ALERTS, TRIAGED)
# Blocking reads must return before redis-py's socket_timeout (5s by default since 7.x), or a
# quiet stream raises TimeoutError. A 5s block crashed the agent on its first quiet spell.
BLOCK_MS = 1_000
STREAM_MAXLEN = 100_000  # ponytail: capped in Redis; persist to Postgres when history matters
