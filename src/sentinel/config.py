from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """All runtime config comes from env vars (12-factor). See .env.example."""

    model_config = SettingsConfigDict(env_file=".env", env_prefix="SENTINEL_", extra="ignore")

    env: str = "local"
    log_level: str = "INFO"
    redis_url: str = "redis://localhost:6379/0"
    database_url: str = "postgresql+psycopg://sentinel:sentinel@localhost:5432/sentinel"
    anomaly_model_path: Path = Path("artifacts/anomaly.joblib")
    anthropic_model: str = "claude-haiku-5-5"
    embed_cache_dir: Path = Path("artifacts/fastembed")
    knowledge_dir: Path = Path("knowledge")
    mcp_url: str = "http://localhost:8001/mcp"


@lru_cache
def get_settings() -> Settings:
    return Settings()
