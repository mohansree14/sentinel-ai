LOGS = "logs"
ALERTS = "alerts"
TRIAGED = "triaged"
STREAMS = (LOGS, ALERTS, TRIAGED)
STREAM_MAXLEN = 100_000  # ponytail: capped in Redis; persist to Postgres when history matters
