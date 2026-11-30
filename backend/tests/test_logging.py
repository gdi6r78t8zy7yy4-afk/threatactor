"""Structured logging contract (P1-01): one-line JSON, UTC timestamps, request id + exception."""

from __future__ import annotations

import json
import logging
import sys
from datetime import datetime, timezone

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
    assert ts.tzinfo is not None and ts.utcoffset() == timezone.utc.utcoffset(None)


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
