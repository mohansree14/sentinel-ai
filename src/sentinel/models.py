from datetime import UTC, datetime
from typing import Literal

from pydantic import BaseModel, Field

Label = Literal["normal", "brute_force", "sql_injection", "path_traversal", "port_scan"]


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
