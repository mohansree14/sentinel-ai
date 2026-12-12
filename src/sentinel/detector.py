"""Stage 1: cheap anomaly detection. Only flagged IPs reach the LLM agent.

python -m sentinel.detector --train   # train, print held-out metrics, save artifact
python -m sentinel.detector           # run the streaming worker
"""

import argparse
import logging
import random
import re
from datetime import datetime, timedelta
from pathlib import Path
from typing import cast

import joblib
import redis
from sklearn.ensemble import IsolationForest

from sentinel import metrics
from sentinel.config import get_settings
from sentinel.features import FeatureExtractor, vector
from sentinel.generator import next_events
from sentinel.guard import scan
from sentinel.models import Alert, LogEvent
from sentinel.stream import ALERTS, BLOCK_MS, LOGS, STREAM_MAXLEN

log = logging.getLogger(__name__)
COOLDOWN = timedelta(minutes=5)  # one alert per IP per window keeps LLM cost bounded
# Directory traversal, raw or URL-encoded. A single request from a browser agent looks
# ordinary to the model (path traversal was its weakest class, IP recall 0.90).
TRAVERSAL = re.compile(r"(\.|%2e){2}([/\\]|%2f|%5c)", re.IGNORECASE)


def train(ticks: int = 20_000, seed: int = 0) -> IsolationForest:
    """Unsupervised fit on unlabelled mixed traffic, as in production (no clean baseline).

    contamination=0.1 is tuned for recall: stage 1 should over-alert, the LLM filters
    false positives. Normal-only training scored worse (ip_recall 0.73): features that
    are constant in normal traffic (e.g. non-browser agent) never get split on.
    """
    rng = random.Random(seed)  # noqa: S311 - simulation
    fx = FeatureExtractor()
    rows = [vector(fx(e)) for _ in range(ticks) for e in next_events(rng)]
    return IsolationForest(n_estimators=200, contamination=0.1, random_state=seed).fit(rows)


def alerts_for(
    model: IsolationForest, events: list[LogEvent], fx: FeatureExtractor
) -> list[Alert | None]:
    """Stage 1 over a batch of time-ordered events: an Alert per flagged event, else None.

    Two signals: the model, plus signature rules for prompt injection and directory
    traversal, which can look like ordinary browser traffic to the model.
    """
    if not events:
        return []
    features = [fx(e) for e in events]
    rows = [vector(f) for f in features]
    hits = model.predict(rows) == -1
    scores = -model.score_samples(rows)
    out: list[Alert | None] = []
    for event, feats, hit, score in zip(events, features, hits, scores, strict=True):
        rules = [f"prompt_injection:{f}" for f in scan(event)]
        if TRAVERSAL.search(event.path):
            rules.append("path_traversal:path")
        flagged = bool(hit) or bool(rules)
        out.append(
            Alert(score=float(score), event=event, features=feats, rules=rules) if flagged else None
        )
    return out


def throttle(alerts: list[Alert | None], last_alert: dict[str, datetime]) -> list[Alert]:
    """At most one alert per IP per COOLDOWN: keeps LLM calls proportional to attackers."""
    kept = []
    for alert in alerts:
        if alert is None:
            continue
        ip, ts = alert.event.source_ip, alert.event.ts
        if (prev := last_alert.get(ip)) and ts - prev < COOLDOWN:
            continue
        last_alert[ip] = ts
        kept.append(alert)
    return kept


def evaluate(model: IsolationForest, ticks: int = 5_000, seed: int = 1) -> dict[str, float]:
    """Precision/recall/F1 per event, plus recall per attacking IP (what alerting cares about),
    overall and per attack type. Uses a different seed than training: held-out traffic.
    """
    rng = random.Random(seed)  # noqa: S311 - simulation
    events = [e for _ in range(ticks) for e in next_events(rng)]
    preds = [a is not None for a in alerts_for(model, events, FeatureExtractor())]
    tp = sum(p and e.label != "normal" for p, e in zip(preds, events, strict=True))
    fp = sum(p and e.label == "normal" for p, e in zip(preds, events, strict=True))
    fn = sum(not p and e.label != "normal" for p, e in zip(preds, events, strict=True))
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    flagged = {e.source_ip for p, e in zip(preds, events, strict=True) if p}

    def ip_recall(label: str | None) -> float:
        ips = {e.source_ip for e in events if e.label != "normal" and label in (None, e.label)}
        return len(ips & flagged) / len(ips) if ips else 0.0

    metrics = {"precision": precision, "recall": recall, "f1": f1, "ip_recall": ip_recall(None)}
    for label in sorted({e.label for e in events} - {"normal"}):
        metrics[f"ip_recall.{label}"] = ip_recall(label)
    return metrics


def load_or_train(path: Path) -> IsolationForest:
    if path.exists():
        return cast(IsolationForest, joblib.load(path))
    log.warning("no model at %s, training a fresh one", path)
    return train()


def run() -> None:
    settings = get_settings()
    model = load_or_train(settings.anomaly_model_path)
    r = redis.Redis.from_url(settings.redis_url)
    fx = FeatureExtractor()
    last_alert: dict[str, datetime] = {}
    metrics.serve()
    # ponytail: single consumer because features are per-IP stateful; shard by IP to scale out
    last_id: str | bytes = "$"
    log.info("detector listening on '%s'", LOGS)
    while True:
        resp = cast(
            list[tuple[bytes, list[tuple[bytes, dict[bytes, bytes]]]]],
            r.xread({LOGS: last_id}, block=BLOCK_MS, count=500),
        )
        for _stream, entries in resp:
            last_id = entries[-1][0]
            events = [LogEvent.model_validate_json(f[b"data"]) for _, f in entries]
            metrics.EVENTS.inc(len(events))
            for alert in throttle(alerts_for(model, events, fx), last_alert):
                r.xadd(ALERTS, {"data": alert.model_dump_json()}, maxlen=STREAM_MAXLEN)
                metrics.ALERTS.labels(source="rule" if alert.rules else "model").inc()
                log.info("alert %s ip=%s score=%.3f", alert.id, alert.event.source_ip, alert.score)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--train", action="store_true", help="train and save the model")
    args = parser.parse_args()
    logging.basicConfig(level=get_settings().log_level, format="%(asctime)s %(name)s %(message)s")

    if args.train:
        path = get_settings().anomaly_model_path
        model = train()
        print({k: round(float(v), 3) for k, v in evaluate(model).items()})
        path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(model, path)
        print(f"saved {path}")
    else:
        run()


if __name__ == "__main__":
    main()
