"""Request-scoped correlation id (contextvar + scope key) shared by middleware, handlers, logs."""

from __future__ import annotations

from contextvars import ContextVar

REQUEST_ID_HEADER = "X-Request-ID"
MAX_REQUEST_ID_LENGTH = 128

_request_id: ContextVar[str] = ContextVar("app.request_id", default="")


def get_request_id() -> str:
    """Current request id, or "" outside a request context."""
    return _request_id.get()
