"""Application configuration — pydantic-settings, fail-fast on invalid or missing input.

Required variables are surfaced by name in the raised SettingsError so operators see exactly
what is missing at startup (P1-01 acceptance). Secrets arrive via environment only; `.env` is a
local-dev convenience and never committed.
"""

from __future__ import annotations

from functools import lru_cache
from typing import Literal

from pydantic import Field, ValidationError, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

LogLevel = Literal["DEBUG", "INFO", "WARNING", "ERROR"]

#: Environment variables that must be present for startup to proceed.
REQUIRED_VARS: tuple[str, ...] = ("DATABASE_URL", "REDIS_URL", "JWT_SECRET")


class ConfigurationError(RuntimeError):
    """Raised at startup when configuration is missing or invalid (fail-fast)."""


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    environment: Literal["local", "test", "production"] = "local"
    log_level: LogLevel = "INFO"

    # Required — startup fails listing these names when absent.
    database_url: str
    redis_url: str

    jwt_secret: str = Field(min_length=32)
    access_token_ttl_seconds: int = Field(default=900, ge=60, le=3600)  # ADR-009: 15 min
    refresh_token_ttl_days: int = Field(default=14, ge=1, le=90)
    login_rate_limit_attempts: int = Field(default=5, ge=1, le=100)
    login_rate_limit_window_seconds: int = Field(default=60, ge=5, le=3600)
    # KI-007 (P8-04): 0 = never trust X-Forwarded-For (key on socket IP; correct for the
    # documented single-host deployment). N>0 means exactly N trusted proxy hops sit in front
    # and the refresh limiter keys on the Nth-from-right XFF entry. Never raise this unless
    # every hop is genuinely yours — clients can forge everything to the left of it.
    trusted_proxy_hops: int = Field(default=0, ge=0, le=10)

    health_check_timeout_seconds: float = Field(default=3.0, gt=0, le=10)
    cors_origins: list[str] = []

    # P9-05 ops backup-status (GET /api/v1/ops/backup-status): directory holding the
    # sidecar's last-drill-status.json and the off-host replicator's
    # last-copy-status.json. The api container mounts the backup-dumps volume read-only
    # at /dumps (docker-compose.yml); the volume is created empty when the opt-in
    # profiles never ran, and the endpoint then reports not-running (never a 500).
    ops_status_dir: str = "/dumps"
    # Freshness window for those markers — the SAME documented knob as
    # scripts/ops-status.sh (identical env var name + default, shared convention):
    # 172800s = 48h = 2× the daily BACKUP_INTERVAL_SECONDS / BACKUP_OFFHOST_INTERVAL_SECONDS
    # (RUNBOOK monitoring-hook pattern: "ts older than 2× the dump interval = stale").
    # Tune both sides together to 2× your actual interval.
    ops_freshness_seconds: int = Field(default=172800, ge=1)

    # P9-07 (ADR-028 decision 5): daily scheduled ingestion — arq cron jobs in the worker.
    # Master gate: false (test/staging) keeps the crons registered but no-ops them and
    # writes no status file, so scripts/ops-status.sh reports ingest-status WARN
    # "not configured/running" — the opt-in-absent posture, same convention as the
    # backup legs. The crons re-read this at invocation (not registration), so the
    # worker's registered job set stays deterministic.
    ingest_enabled: bool = True
    # Optional STIX/TAXII pull leg — default OFF: zero TAXII calls when disabled (the
    # client is never even constructed). TAXII persistence is deliberately out of scope
    # (app/connectors/taxii.py is a client foundation with no collect() semantics); the
    # leg validates the bundle and reports the object count on the status surface.
    ingest_taxii_enabled: bool = False
    taxii_url: str = ""  # TAXII 2.1 server root (required when the leg is enabled)
    taxii_collection: str = ""  # collection id to pull (empty = first from discovery)
    # Daily-leg fire time (UTC) — the "interval knob" for an arq wall-clock cron:
    # daily cadence is the ADR-028 d5 decision; this tunes WHEN. The weekly ATT&CK
    # re-ingest schedule is a module constant in app.workers.ingest (cadence changes
    # are ADR-level, like the ADR-015 version pin).
    ingest_hour: int = Field(default=4, ge=0, le=23)
    ingest_minute: int = Field(default=0, ge=0, le=59)
    # Where the worker writes last-ingest-status.json — the ingest-status volume mount
    # in docker-compose.yml (worker rw). scripts/ops-status.sh reads it via the matching
    # read path (OPS_STATUS_DIR override / volume mountpoint / `compose run worker`).
    ingest_status_dir: str = "/ingest-status"

    @field_validator("cors_origins")
    @classmethod
    def _reject_wildcard_origins(cls, value: list[str]) -> list[str]:
        # CORS middleware always sets allow_credentials=True (ADR-009 cookie sessions), so a
        # wildcard would echo any Origin with credentials — the classic credentialed-CORS flaw.
        bad = [origin for origin in value if "*" in origin]
        if bad:
            raise ValueError(
                "wildcard CORS origins are forbidden under credential mode; list explicit origins "
                f"(offending: {', '.join(bad)})"
            )
        return value

    @field_validator("database_url")
    @classmethod
    def _require_asyncpg_dsn(cls, value: str) -> str:
        if not value.startswith("postgresql+asyncpg://"):
            raise ValueError(
                "must use the postgresql+asyncpg:// scheme (the async engine is the only "
                "supported driver)"
            )
        return value

    @field_validator("redis_url")
    @classmethod
    def _require_redis_scheme(cls, value: str) -> str:
        if not value.startswith(("redis://", "rediss://")):
            raise ValueError("must use the redis:// or rediss:// scheme")
        return value


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Cached settings accessor; fails fast listing missing variables by name.

    Tests clear the cache via ``get_settings.cache_clear()``.
    """
    try:
        return Settings()  # pydantic-settings injects env/dotenv values
    except ValidationError as exc:
        missing = sorted(
            {str(err["loc"][0]).upper() for err in exc.errors() if err["type"] == "missing"}
        )
        detail = "; ".join(
            f"{'.'.join(str(part) for part in err['loc']) or '<root>'}: {err['msg']}"
            for err in exc.errors()
        )
        missing_part = (
            f" Missing required variable(s): {', '.join(missing)}." if missing else ""
        )
        raise ConfigurationError(
            f"Backend startup aborted — invalid configuration.{missing_part} Details: {detail}"
        ) from exc
