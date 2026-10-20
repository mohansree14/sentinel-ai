from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """All runtime config comes from env vars (12-factor). See .env.example."""

    model_config = SettingsConfigDict(env_file=".env", env_prefix="SENTINEL_", extra="ignore")

    env: str = "local"
    log_level: str = "INFO"
    redis_url: str = "redis://localhost:6379/0"
    database_url: str = "postgresql+psycopg://sentinel:sentinel@localhost:5432/sentinel"
    anomaly_model_path: Path = Path("artifacts/anomaly.joblib")
    llm_provider: Literal["anthropic", "nvidia"] = "anthropic"
    anthropic_model: str = "claude-haiku-5-5"
    nvidia_model: str = "nvidia/nemotron-3.5-super-vl-120b-a12b"
    embed_cache_dir: Path = Path("artifacts/fastembed")
    knowledge_dir: Path = Path("knowledge")
    mcp_url: str = "http://localhost:8001/mcp"
    metrics_port: int = 9100

    @property
    def llm_model(self) -> str:
        return self.nvidia_model if self.llm_provider == "nvidia" else self.anthropic_model

    @property
    def llm_key_var(self) -> str:
        return "NVIDIA_API_KEY" if self.llm_provider == "nvidia" else "ANTHROPIC_API_KEY"


@lru_cache
def get_settings() -> Settings:
    return Settings()
