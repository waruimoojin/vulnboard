from functools import lru_cache

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class WorkerSettings(BaseSettings):
    """Configuration du worker. Il ne reçoit que l'accès à la base : pas de secret JWT."""

    model_config = SettingsConfigDict(
        env_prefix="VULNBOARD_WORKER_", env_file=".env", extra="ignore"
    )

    poll_seconds: float = Field(default=5.0, gt=0)
    batch_size: int = Field(default=10, ge=1, le=100)
    # Limites par rapport (T05, T16)
    parse_timeout_seconds: int = Field(default=30, ge=1)
    max_findings: int = Field(default=10_000, ge=1)


@lru_cache
def get_worker_settings() -> WorkerSettings:
    return WorkerSettings()
