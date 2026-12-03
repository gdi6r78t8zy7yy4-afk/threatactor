"""Structured logging contract (P1-01): one-line JSON, UTC timestamps, request id + exception."""

from __future__ import annotations

import json
import logging
import re
import sys
from datetime import UTC, datetime
from pathlib import Path

from app.core.logging_config import JsonLogFormatter


def _record(**attrs: object) -> logging.LogRecord:
    record = logging.makeLogRecord(
        {"name": "app.test", "levelno": logging.ERROR, "levelname": "ERROR", "msg": "event.name"}
    )
    for key, value in attrs.items():
        setattr(record, key, value)
    return record


def test_json_line_contains_core_fields() -> None:
    line = JsonLogFormatter().format(_record(request_id="rid-123"))
    payload = json.loads(line)
    assert payload["message"] == "event.name"
    assert payload["level"] == "ERROR"
    assert payload["logger"] == "app.test"
    assert payload["request_id"] == "rid-123"


def test_timestamp_is_utc_aware() -> None:
    payload = json.loads(JsonLogFormatter().format(_record()))
    ts = datetime.fromisoformat(payload["timestamp"])
    assert ts.tzinfo is not None and ts.utcoffset() == UTC.utcoffset(None)


def test_exception_serialised_as_text_field() -> None:
    try:
        raise ValueError("kaboom")
    except ValueError:
        record = _record(exc_info=sys.exc_info())

    payload = json.loads(JsonLogFormatter().format(record))
    assert "ValueError" in payload["exception"]
    assert "kaboom" in payload["exception"]


def test_request_id_omitted_when_unset() -> None:
    payload = json.loads(JsonLogFormatter().format(_record()))
    assert "request_id" not in payload


# --- P7-05 KI triage pins -------------------------------------------------------------
# KI-001: uvicorn's own loggers (incl. "Exception in ASGI application" tracebacks) bypassed
# the JSON pipeline and printed plaintext to stderr. Fix = a --log-config file wired into the
# image CMD; these tests pin the contract so it cannot silently regress.


def test_uvicorn_log_config_routes_server_logs_to_json() -> None:
    cfg_path = Path(__file__).resolve().parents[1] / "uvicorn_log_config.json"
    cfg = json.loads(cfg_path.read_text())
    assert cfg["disable_existing_loggers"] is False
    assert cfg["formatters"]["default"]["()"] == "app.core.logging_config.JsonLogFormatter"
    for name in ("uvicorn", "uvicorn.error", "uvicorn.access"):
        assert cfg["loggers"][name]["handlers"] == ["console"]
        assert cfg["loggers"][name]["propagate"] is False


def test_api_image_ships_and_uses_uvicorn_log_config() -> None:
    dockerfile = (Path(__file__).resolve().parents[1] / "Dockerfile").read_text()
    assert re.search(r"^COPY uvicorn_log_config\.json", dockerfile, re.M)
    assert "--log-config" in dockerfile and "uvicorn_log_config.json" in dockerfile


def test_worker_arq_logs_do_not_double_emit() -> None:
    """KI-002 pin: arq installs its own stdout handler; a root handler (basicConfig) made every
    worker line appear twice. The arq tree must not propagate to root."""
    import app.workers.settings  # noqa: F401  (import executes the logging wiring)

    assert logging.getLogger("arq").propagate is False
