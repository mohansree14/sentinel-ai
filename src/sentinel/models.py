from datetime import UTC, datetime
from typing import Literal
from uuid import uuid4

from pydantic import AliasChoices, BaseModel, Field

Label = Literal[
    "normal", "brute_force", "sql_injection", "path_traversal", "port_scan", "prompt_injection"
]
AttackType = Literal[
    "brute_force",
    "sql_injection",
    "path_traversal",
    "port_scan",
    "prompt_injection",
    "benign",
    "other",
]
Severity = Literal["low", "medium", "high", "critical"]
Action = Literal["block_ip", "rate_limit", "monitor", "none"]


class LogEvent(BaseModel):
    """One web/auth access log line.

    `label` is ground truth from the simulator. It exists for evals only and
    must never be used as a feature by the detection model.
    """

    ts: datetime = Field(default_factory=lambda: datetime.now(UTC))
    source_ip: str
    method: str
    path: str
    status: int
    user: str | None = None
    user_agent: str
    latency_ms: int
    label: Label = "normal"


class Alert(BaseModel):
    """Raised by the detector for an anomalous event."""

    id: str = Field(default_factory=lambda: uuid4().hex[:12])
    score: float
    event: LogEvent
    features: dict[str, float]
    rules: list[str] = []


class Triage(BaseModel):
    """LLM verdict on an alert."""

    attack_type: AttackType
    severity: Severity
    explanation: str = Field(
        description="2-3 sentences for an on-call engineer, citing evidence",
        # Nemotron names this field "evidence" for some inputs, consistently at temperature 0.
        validation_alias=AliasChoices("explanation", "evidence"),
    )


class Recommendation(BaseModel):
    action: Action
    rationale: str = Field(description="One sentence")


class TriagedAlert(BaseModel):
    alert_id: str
    source_ip: str
    triage: Triage
    recommendation: Recommendation | None
    references: list[str] = Field(default=[], description="Knowledge chunks the verdict used")
    tools_used: list[str] = []
    blocked: bool = False
    model: str
    latency_ms: int
