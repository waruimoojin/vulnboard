"""Configuration de l'API, lue depuis les variables d'environnement (préfixe VULNBOARD_).

Aucun secret n'a de valeur par défaut : l'API refuse de démarrer si JWT_SECRET manque
ou est trop court (menace T02 du threat model).
"""

from functools import lru_cache
from typing import Literal

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class DatabaseSettings(BaseSettings):
    """Accès à la base uniquement.

    Séparé du reste pour que le worker puisse se connecter à la base sans jamais
    recevoir le secret JWT de l'API (moindre privilège, ADR 0008).
    """

    model_config = SettingsConfigDict(env_prefix="VULNBOARD_", env_file=".env", extra="ignore")

    database_url: str = "postgresql+psycopg://vulnboard:vulnboard@localhost:5432/vulnboard"


class Settings(DatabaseSettings):
    env: Literal["dev", "test", "staging", "prod"] = "dev"

    # Secret de signature des JWT : obligatoire, 32 caractères minimum.
    jwt_secret: SecretStr = Field(min_length=32)
    jwt_algorithm: Literal["HS256"] = "HS256"
    access_token_minutes: int = Field(default=15, ge=1, le=60)

    # Protection contre le bruteforce (T01)
    max_failed_logins: int = 5
    lockout_minutes: int = 15
    rate_limit_enabled: bool = True
    login_rate_limit: str = "10/minute"

    # Ingestion des rapports de scan (T05, T15)
    ingest_rate_limit: str = "30/minute"
    max_report_bytes: int = 5 * 1024 * 1024  # 5 Mo
    max_report_depth: int = 32  # profondeur maximale d'imbrication du JSON

    cors_origins: list[str] = []

    @property
    def docs_enabled(self) -> bool:
        # La documentation interactive (/docs) n'est pas exposée en staging ni en prod (T12).
        return self.env in ("dev", "test")


@lru_cache
def get_settings() -> Settings:
    return Settings()


@lru_cache
def get_database_settings() -> DatabaseSettings:
    return DatabaseSettings()
