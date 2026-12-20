"""
Intrusence Backend Configuration.

Reads settings from environment variables (via .env file).
The app refuses to start if SECRET_KEY is missing or set to the placeholder.
"""

from pydantic_settings import BaseSettings
from pydantic import field_validator, PositiveInt
from typing import List
from functools import lru_cache


class Settings(BaseSettings):
    # ---- Security ----
    SECRET_KEY: str
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60

    # ---- Database ----
    DATABASE_URL: str = "sqlite:///./ainids.db"

    # ---- CORS ----
    ALLOWED_ORIGINS: str = "http://localhost:5173,http://127.0.0.1:5173"

    # ---- Upload ----
    MAX_UPLOAD_MB: int = 200

    # ---- Detection ----
    LIVE_INGEST_ENABLED: bool = False
    FREQUENCY_WINDOW_SECONDS: PositiveInt = 60
    FREQUENCY_CAP: PositiveInt = 20
    ALERT_THRESHOLD: int = 30  # risk score 0-100
    ALERT_DEDUP_WINDOW_SECONDS: PositiveInt = 300

    # ---- Response ----
    RESPONSE_MODE: str = "dry-run"  # "dry-run" | "enabled"

    @field_validator("LIVE_INGEST_ENABLED", mode="before")
    @classmethod
    def live_opt_in(cls, value) -> bool:
        return value is True or (isinstance(value, str) and value.lower() == "true")

    @field_validator("SECRET_KEY")
    @classmethod
    def secret_key_must_be_set(cls, v: str) -> str:
        if not v or v == "CHANGE_ME_TO_A_STRONG_RANDOM_STRING":
            raise ValueError(
                "SECRET_KEY is not set or still uses the placeholder value. "
                "Generate one with: python -c \"import secrets; print(secrets.token_urlsafe(64))\""
            )
        if len(v) < 32:
            raise ValueError("SECRET_KEY must be at least 32 characters long.")
        return v

    @property
    def allowed_origins_list(self) -> List[str]:
        """Parse comma-separated ALLOWED_ORIGINS into a list."""
        return [origin.strip() for origin in self.ALLOWED_ORIGINS.split(",")]

    class Config:
        env_file = ".env"
        env_file_encoding = "utf-8"
        case_sensitive = True


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return a cached Settings instance."""
    return Settings()
