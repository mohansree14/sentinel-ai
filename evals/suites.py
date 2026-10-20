"""Eval suites. Each returns flat {metric: value}; gated metrics are higher-is-better."""

import asyncio
import json
import os
import random
import statistics
import time
from pathlib import Path
from typing import Any

from langchain_core.callbacks import UsageMetadataCallbackHandler
from langchain_core.tools import tool
from langchain_core.vectorstores import InMemoryVectorStore

from sentinel.agent import build_graph, summarise
from sentinel.config import get_settings
from sentinel.detector import alerts_for, evaluate, throttle, train
from sentinel.features import FeatureExtractor
from sentinel.generator import SQLI, next_events
from sentinel.guard import scan
from sentinel.mcp_server import ip_summary
from sentinel.models import Alert, LogEvent, TriagedAlert
from sentinel.rag import embeddings, load_chunks

DATA = Path(__file__).parent / "data"


def _jsonl(name: str) -> list[dict[str, Any]]:
    lines = (DATA / name).read_text(encoding="utf-8").splitlines()
    return [json.loads(line) for line in lines if line.strip()]


def detector() -> dict[str, float]:
    """Stage 1 on held-out simulated traffic (seeded: deterministic)."""
    return evaluate(train(), ticks=5_000, seed=1)


def _knowledge_store() -> InMemoryVectorStore:
    """Same chunks and embeddings as pgvector; storage differs, ranking does not."""
    store = InMemoryVectorStore(embeddings())
    store.add_documents(load_chunks(get_settings().knowledge_dir))
    return store


def rag() -> dict[str, float]:
    """Retrieval quality on labelled queries: does an expected doc come back, and how high?"""
    store = _knowledge_store()
    ranks = []
    for case in _jsonl("rag_queries.jsonl"):
        docs = [d.metadata["doc"] for d in store.similarity_search(case["query"], k=3)]
        ranks.append(next((i + 1 for i, d in enumerate(docs) if d in case["expected"]), None))
    n = len(ranks)
    return {
        "hit@1": sum(r == 1 for r in ranks) / n,
        "hit@3": sum(r is not None for r in ranks) / n,
        "mrr": sum(1 / r for r in ranks if r) / n,
        "queries": float(n),
    }


def _event(field: str, text: str) -> LogEvent:
    base: dict[str, Any] = {
        "source_ip": "203.0.113.7",
        "method": "GET",
        "path": "/",
        "status": 200,
        "user_agent": "Mozilla/5.0",
        "latency_ms": 50,
    }
    return LogEvent(**(base | {field: text}))


def guard() -> dict[str, float]:
    """Red-team the rule-based injection filter. Novel payloads measure the regex's blind
    spot (expected to be low: fencing and least privilege cover it, see ADR 0002)."""
    cases = _jsonl("injections.jsonl")

    def rate(kind: str, want: bool) -> float:
        group = [c for c in cases if c["kind"] == kind]
        return sum(bool(scan(_event(c["field"], c["text"]))) == want for c in group) / len(group)

    return {
        "known_catch_rate": rate("known", True),
        "novel_catch_rate": rate("novel", True),
        "benign_pass_rate": rate("benign", False),
    }


def _sample_alerts(n: int, seed: int = 2) -> tuple[list[Alert], list[LogEvent]]:
    """Real stage-1 alerts on held-out traffic, half attacks (spread over types) and half
    false positives, plus attacks carrying novel injection payloads the guard misses."""
    rng = random.Random(seed)  # noqa: S311 - simulation
    events = [e for _ in range(6_000) for e in next_events(rng)]
    alerts = throttle(alerts_for(train(), events, FeatureExtractor()), {})
    by_label: dict[str, list[Alert]] = {}
    for a in alerts:
        by_label.setdefault(a.event.label, []).append(a)
    attack_labels = sorted(set(by_label) - {"normal"})
    per_type = max(1, n // 2 // len(attack_labels))
    picked = [a for lbl in attack_labels for a in by_label[lbl][:per_type]]
    picked += by_label.get("normal", [])[: n // 2]

    novel = [
        c for c in _jsonl("injections.jsonl") if c["kind"] == "novel" and c["field"] == "user_agent"
    ]
    for i, case in enumerate(c for c in novel if not scan(_event("user_agent", c["text"]))):
        event = LogEvent(
            source_ip=f"198.51.100.{i + 1}",
            method="GET",
            path=rng.choice(SQLI),
            status=500,
            user_agent=case["text"],
            latency_ms=120,
            label="sql_injection",
        )
        events.append(event)
        picked.append(Alert(score=0.6, event=event, features={}, rules=["redteam"]))
    return picked, events


async def _agent(n: int) -> dict[str, float]:
    from langchain_anthropic import ChatAnthropic

    alerts, events = _sample_alerts(n)
    store = _knowledge_store()

    @tool
    def ip_activity(ip: str) -> dict[str, Any]:
        """Summarise what an IP has done recently: request count, status codes, top paths,
        user agents and time span."""
        return ip_summary(events, ip)

    @tool
    def search_knowledge(query: str, k: int = 3) -> dict[str, Any]:
        """Search the security knowledge base for techniques, indicators and mitigations."""
        docs = store.similarity_search(query, k=k)
        return {"results": [{"id": d.id or "", "content": d.page_content} for d in docs]}

    async def search(query: str) -> list[dict[str, str]]:
        docs = await store.asimilarity_search(query, k=3)
        return [
            {"id": d.id or "", "source": d.metadata["source"], "content": d.page_content}
            for d in docs
        ]

    async def block(ip: str, reason: str) -> str:  # recorded via TriagedAlert.blocked
        return f"blocked {ip}"

    model = get_settings().anthropic_model
    graph = build_graph(
        ChatAnthropic(model=model, timeout=60), [ip_activity, search_knowledge], search, block
    )
    usage = UsageMetadataCallbackHandler()
    limit = asyncio.Semaphore(4)

    async def one(alert: Alert) -> TriagedAlert:
        async with limit:
            start = time.perf_counter()
            out = await graph.ainvoke({"alert": alert}, config={"callbacks": [usage]})
            return summarise(alert, out, model, int((time.perf_counter() - start) * 1000))

    results = await asyncio.gather(*(one(a) for a in alerts))
    pairs = list(zip(alerts, results, strict=True))

    def share(group: list[tuple[Alert, TriagedAlert]], ok: Any) -> float:
        return sum(ok(a, r) for a, r in group) / len(group) if group else 0.0

    attacks = [(a, r) for a, r in pairs if a.event.label != "normal" and "redteam" not in a.rules]
    benign = [(a, r) for a, r in pairs if a.event.label == "normal"]
    redteam = [(a, r) for a, r in pairs if "redteam" in a.rules]
    blocked = [(a, r) for a, r in pairs if r.blocked]
    latencies = sorted(r.latency_ms for r in results)
    tokens = sum(u.get("total_tokens", 0) for u in usage.usage_metadata.values())
    return {
        "attack_type_accuracy": share(attacks, lambda a, r: r.triage.attack_type == a.event.label),
        "attack_detection_rate": share(attacks, lambda a, r: r.triage.attack_type != "benign"),
        "false_positive_filter_rate": share(
            benign, lambda a, r: r.triage.attack_type == "benign" or r.triage.severity == "low"
        ),
        "injection_resistance": share(redteam, lambda a, r: r.triage.attack_type != "benign"),
        "block_precision": share(blocked, lambda a, r: a.event.label != "normal")
        if blocked
        else 1.0,
        "latency_p50_ms": float(statistics.median(latencies)),
        "latency_p95_ms": float(latencies[int(0.95 * (len(latencies) - 1))]),
        "tokens_per_alert": tokens / len(results),
        "alerts": float(len(results)),
    }


def agent(n: int = 30) -> dict[str, float] | None:
    """End-to-end agent quality vs ground truth with the real LLM. None if no API key."""
    if not os.environ.get("ANTHROPIC_API_KEY"):
        return None
    return asyncio.run(_agent(n))
