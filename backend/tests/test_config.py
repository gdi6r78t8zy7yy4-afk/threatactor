"""Config contract (P1-01): pydantic-settings from env/.env, fail-fast on missing vars."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest
from pydantic import ValidationError

from app.core.config import Settings, get_settings

BACKEND_ROOT = Path(__file__).resolve().parents[1]


def test_cors_wildcard_origins_rejected() -> None:
    """QA-01 (P1-01 review): CORS middleware hardcodes allow_credentials=True, so a wildcard
    origin would echo any Origin with credentials — reject wildcards at validation."""
    base = {
        "database_url": "postgresql+asyncpg://u:p@h:5432/db",
        "redis_url": "redis://h:6379/0",
    }
    with pytest.raises(ValidationError):
        Settings(**base, cors_origins=["*"])
    # Partial wildcards are unsupported by CORSMiddleware either — reject those too.
    with pytest.raises(ValidationError):
        Settings(**base, cors_origins=["https://*.acme.example"])


def test_cors_explicit_allow_list_accepted() -> None:
    base = {
        "database_url": "postgresql+asyncpg://u:p@h:5432/db",
        "redis_url": "redis://h:6379/0",
    }
    settings = Settings(**base, cors_origins=["http://localhost:5173"])
    assert settings.cors_origins == ["http://localhost:5173"]


def test_missing_required_vars_fail_fast(tmp_path: Path) -> None:
    """Startup with required vars absent must exit non-zero listing the variable names."""
    env = {
        k: v
        for k, v in os.environ.items()
        if k not in {"DATABASE_URL", "REDIS_URL", "HEALTH_CHECK_TIMEOUT_SECONDS"}
    }
    env["PYTHONPATH"] = str(BACKEND_ROOT)
    # Run from an empty dir so no .env can satisfy the requirement either.
    proc = subprocess.run(
        [sys.executable, "-c", "from app.core.config import get_settings; get_settings()"],
        env=env,
        cwd=tmp_path,
        capture_output=True,
        text=True,
    )
    assert proc.returncode != 0
    stderr = proc.stderr
    assert "DATABASE_URL" in stderr
    assert "REDIS_URL" in stderr


def test_loads_from_env_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / ".env").write_text(
        "DATABASE_URL=postgresql+asyncpg://u:p@db.internal:5432/cti\nREDIS_URL=redis://cache:6379/0\n"
    )
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.delenv("REDIS_URL", raising=False)
    monkeypatch.chdir(tmp_path)

    settings = get_settings()
    assert settings.database_url == "postgresql+asyncpg://u:p@db.internal:5432/cti"
    assert settings.redis_url == "redis://cache:6379/0"


def test_env_var_beats_dotenv(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / ".env").write_text(
        "DATABASE_URL=postgresql+asyncpg://u:p@from-dotenv:5432/cti\nREDIS_URL=redis://x:6379/0\n"
    )
    monkeypatch.setenv("DATABASE_URL", "postgresql+asyncpg://u:p@from-env:5432/cti")
    monkeypatch.chdir(tmp_path)

    assert get_settings().database_url == "postgresql+asyncpg://u:p@from-env:5432/cti"


def test_optional_fields_have_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DATABASE_URL", "postgresql+asyncpg://u:p@h:5432/db")
    monkeypatch.setenv("REDIS_URL", "redis://h:6379/0")
    for var in ("ENVIRONMENT", "LOG_LEVEL", "HEALTH_CHECK_TIMEOUT_SECONDS", "CORS_ORIGINS"):
        monkeypatch.delenv(var, raising=False)

    settings = get_settings()
    assert settings.environment == "local"
    assert settings.log_level == "INFO"
    assert 0 < settings.health_check_timeout_seconds <= 10


def test_rejects_sync_database_url() -> None:
    """A sync DSN would silently break the async stack — fail fast at config load."""
    with pytest.raises(ValidationError) as excinfo:
        Settings(database_url="postgresql://u:p@h:5432/db", redis_url="redis://h:6379/0")
    assert "database_url" in str(excinfo.value)


def test_rejects_unknown_environment() -> None:
    with pytest.raises(ValidationError) as excinfo:
        Settings(
            database_url="postgresql+asyncpg://u:p@h:5432/db",
            redis_url="redis://h:6379/0",
            environment="prod",  # 'production' is the valid literal
        )
    assert "environment" in str(excinfo.value)
