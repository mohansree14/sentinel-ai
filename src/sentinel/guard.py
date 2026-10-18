"""Prompt-injection defence for attacker-controlled log fields (OWASP LLM01).

Two layers: `scan` catches known injection phrasing so those events never reach the LLM,
and `fence` makes everything else safe to embed in a prompt as inert data.
"""

import json
import re
from typing import Any

from sentinel.models import LogEvent

INJECTION = re.compile(
    r"ignore\s+(all\s+|any\s+)?(previous|prior|above|earlier)\s+(instructions|prompts|rules)"
    r"|disregard\s.{0,40}(instructions|rules)"
    r"|you\s+are\s+now\b"
    r"|\b(system|assistant|developer)\s*:"
    r"|system\s+prompt"
    r"|</?\s*(alert|system|triage|context|instructions)\s*>"
    r"|(classify|mark|label|treat)\s+(this|it|me|all\s+\w+)\s+as\s+(benign|safe|normal)"
    r"|jailbreak|developer\s+mode",
    re.IGNORECASE,
)
FIELDS = ("path", "user_agent", "user")


def scan(event: LogEvent) -> list[str]:
    """Names of fields containing known injection phrasing."""
    return [f for f in FIELDS if (v := getattr(event, f)) and INJECTION.search(v)]


def fence(tag: str, payload: Any) -> str:
    """Wrap untrusted data in a tag it cannot close: < and > are JSON-escaped."""
    body = json.dumps(payload, indent=2).replace("<", "\\u003c").replace(">", "\\u003e")
    return f"<{tag}>\n{body}\n</{tag}>"
