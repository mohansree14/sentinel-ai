LOGS = "logs"
ALERTS = "alerts"
TRIAGED = "triaged"
DEAD_LETTERS = "alerts_dead"  # alerts whose triage kept failing; inspect and replay
STREAMS = (LOGS, ALERTS, TRIAGED)
STREAM_MAXLEN = 100_000  # ponytail: capped in Redis; persist to Postgres when history matters
