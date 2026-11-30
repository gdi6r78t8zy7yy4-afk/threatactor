"""Request-id middleware: echo/generate X-Request-ID, expose it to logs and error handlers."""

from __future__ import annotations

from uuid import uuid4

from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.requests import Request
from starlette.responses import Response

from app.core.request_context import MAX_REQUEST_ID_LENGTH, REQUEST_ID_HEADER, _request_id


class RequestIDMiddleware(BaseHTTPMiddleware):
    async def dispatch(
        self, request: Request, call_next: RequestResponseEndpoint
    ) -> Response:
        # Client-supplied tracing headers are hostile input: cap length, never trust further.
        incoming = request.headers.get(REQUEST_ID_HEADER)
        request_id = (incoming or uuid4().hex)[:MAX_REQUEST_ID_LENGTH]

        # Scope key survives exception unwinding past this middleware, so the outermost
        # unhandled-exception handler can still correlate logs with the response.
        request.scope["request_id"] = request_id
        token = _request_id.set(request_id)
        try:
            response = await call_next(request)
        finally:
            _request_id.reset(token)

        response.headers[REQUEST_ID_HEADER] = request_id
        return response
