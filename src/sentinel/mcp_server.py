"""MCP tool server: the only component with data access. Any MCP client can use it
(the SentinelAI agent, Claude Desktop, Claude Code).

python -m sentinel.mcp_server    # streamable HTTP on :8001/mcp
"""

import ipaddress
from collections import Counter
from functools import lru_cache
from typing import Any, cast

import redis
from mcp.server.fastmcp import FastMCP

from sentinel.config import get_settings
from sentinel.models import LogEvent
from sentinel.stream import LOGS

SCAN_WINDOW = 5_000  # recent log entries examined by ip_activity
MAX_BLOCK_MINUTES = 24 * 60

mcp = FastMCP("sentinel", host="0.0.0.0", port=8001)  # noqa: S104 - container port


@lru_cache
def _redis() -> redis.Redis:
    return redis.Redis.from_url(get_settings().redis_url)


def _public_ip(ip: str) -> str:
    """Trust boundary: tool args come from an LLM or an external client."""
    addr = ipaddress.ip_address(ip.strip())
    if not addr.is_global:
        raise ValueError(f"{addr} is private/reserved; refusing")
    return str(addr)


@mcp.tool()
def ip_activity(ip: str) -> dict[str, Any]:
    """Summarise what an IP has done recently: request count, status codes, top paths,
    user agents and time span. Use it to judge whether activity is automated or targeted."""
    ip = str(ipaddress.ip_address(ip.strip()))
    entries = cast(
        list[tuple[bytes, dict[bytes, bytes]]], _redis().xrevrange(LOGS, count=SCAN_WINDOW)
    )
    return ip_summary([LogEvent.model_validate_json(f[b"data"]) for _, f in entries], ip)


def ip_summary(events: list[LogEvent], ip: str) -> dict[str, Any]:
    """Pure core of ip_activity, shared with the offline evals."""
    events = [e for e in events if e.source_ip == ip]
    if not events:
        return {"ip": ip, "requests": 0}
    return {
        "ip": ip,
        "requests": len(events),
        "statuses": dict(Counter(e.status for e in events)),
        "top_paths": Counter(e.path for e in events).most_common(5),
        "users": sorted({e.user for e in events if e.user}),
        "user_agents": sorted({e.user_agent for e in events}),
        "first_seen": min(e.ts for e in events).isoformat(),
        "last_seen": max(e.ts for e in events).isoformat(),
    }


@mcp.tool()
def search_knowledge(query: str, k: int = 3) -> dict[str, list[dict[str, str]]]:
    """Search the security knowledge base (MITRE ATT&CK, OWASP, internal runbook) for
    techniques, indicators and recommended mitigations."""
    from sentinel.rag import store  # lazy: loads the embedding model on first use

    docs = store().similarity_search(query, k=max(1, min(k, 8)))
    # A single object, not a bare list: MCP splits lists into one content block per item.
    results = [
        {"id": d.id or "", "source": d.metadata["source"], "content": d.page_content} for d in docs
    ]
    return {"results": results}


@mcp.tool()
def block_ip(ip: str, reason: str, ttl_minutes: int = 60) -> str:
    """Block a public IP for ttl_minutes (default 60, max 1440). Destructive: the SentinelAI
    agent only calls this from policy code, never from model output directly."""
    ip = _public_ip(ip)
    ttl = max(1, min(ttl_minutes, MAX_BLOCK_MINUTES))
    _redis().set(f"blocklist:{ip}", reason[:500], ex=ttl * 60)
    return f"blocked {ip} for {ttl} minutes"


if __name__ == "__main__":
    mcp.run(transport="streamable-http")
