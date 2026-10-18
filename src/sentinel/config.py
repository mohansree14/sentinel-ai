from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """All runtime config comes from env vars (12-factor). See .env.example."""

    model_config = SettingsConfigDict(env_file=".env", env_prefix="SENTINEL_", extra="ignore")

    env: str = "local"
    log_level: str = "INFO"
    redis_url: str = "redis://localhost:6379/0"
    database_url: str = "postgresql://sentinel:sentinel@localhost:5432/sentinel"


@lru_cache
def get_settings() -> Settings:
    return Settings()
