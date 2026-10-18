"""Stage 1: cheap anomaly detection. Only flagged IPs reach the LLM agent.

python -m sentinel.detector --train   # train, print held-out metrics, save artifact
python -m sentinel.detector           # run the streaming worker
"""

import argparse
import logging
import random
from datetime import datetime, timedelta
from pathlib import Path
from typing import cast

import joblib
import redis
from sklearn.ensemble import IsolationForest

from sentinel.config import get_settings
from sentinel.features import FeatureExtractor, vector
from sentinel.generator import next_events
from sentinel.guard import scan
from sentinel.models import Alert, LogEvent
from sentinel.stream import ALERTS, LOGS, STREAM_MAXLEN

log = logging.getLogger(__name__)
COOLDOWN = timedelta(minutes=5)  # one alert per IP per window keeps LLM cost bounded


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


def evaluate(model: IsolationForest, ticks: int = 5_000, seed: int = 1) -> dict[str, float]:
    """Precision/recall/F1 per event, plus recall per attacking IP (what alerting cares about).

    Scores the full stage 1: model OR injection rule, exactly as the worker flags events.

    Uses a different seed than training, so this is held-out traffic.
    """
    rng = random.Random(seed)  # noqa: S311 - simulation
    fx = FeatureExtractor()
    events = [e for _ in range(ticks) for e in next_events(rng)]
    model_hits = model.predict([vector(fx(e)) for e in events]) == -1
    preds = [bool(m) or bool(scan(e)) for m, e in zip(model_hits, events, strict=True)]
    tp = sum(p and e.label != "normal" for p, e in zip(preds, events, strict=True))
    fp = sum(p and e.label == "normal" for p, e in zip(preds, events, strict=True))
    fn = sum(not p and e.label != "normal" for p, e in zip(preds, events, strict=True))
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    attackers = {e.source_ip for e in events if e.label != "normal"}
    flagged = {e.source_ip for p, e in zip(preds, events, strict=True) if p}
    ip_recall = len(attackers & flagged) / len(attackers) if attackers else 0.0
    return {"precision": precision, "recall": recall, "f1": f1, "ip_recall": ip_recall}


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
    # ponytail: single consumer because features are per-IP stateful; shard by IP to scale out
    last_id: str | bytes = "$"
    log.info("detector listening on '%s'", LOGS)
    while True:
        resp = cast(
            list[tuple[bytes, list[tuple[bytes, dict[bytes, bytes]]]]],
            r.xread({LOGS: last_id}, block=5000, count=500),
        )
        for _stream, entries in resp:
            for entry_id, fields in entries:
                last_id = entry_id
                event = LogEvent.model_validate_json(fields[b"data"])
                features = fx(event)
                x = [vector(features)]
                # Two signals: the model, plus a rule for prompt injection, which looks like
                # ordinary browser traffic to the model but must never be missed.
                rules = [f"prompt_injection:{f}" for f in scan(event)]
                if model.predict(x)[0] != -1 and not rules:
                    continue
                prev = last_alert.get(event.source_ip)
                if prev and event.ts - prev < COOLDOWN:
                    continue
                last_alert[event.source_ip] = event.ts
                alert = Alert(
                    score=float(-model.score_samples(x)[0]),
                    event=event,
                    features=features,
                    rules=rules,
                )
                r.xadd(ALERTS, {"data": alert.model_dump_json()}, maxlen=STREAM_MAXLEN)
                log.info("alert %s ip=%s score=%.3f", alert.id, event.source_ip, alert.score)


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
