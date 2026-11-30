"""Request-id middleware: echo/generate X-Request-ID, expose it to logs and error handlers."""

from __future__ import annotations

import re
from uuid import uuid4

from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.requests import Request
from starlette.responses import Response

from app.core.request_context import MAX_REQUEST_ID_LENGTH, REQUEST_ID_HEADER, _request_id

#: Character-class guard: client tracing ids are hostile input — alphanumerics plus . _ - only.
_SAFE_REQUEST_ID = re.compile(rf"[A-Za-z0-9._-]{{1,{MAX_REQUEST_ID_LENGTH}}}")


class RequestIDMiddleware(BaseHTTPMiddleware):
    async def dispatch(
        self, request: Request, call_next: RequestResponseEndpoint
    ) -> Response:
        # Client-supplied tracing headers are hostile input: validate shape, never trust further.
        incoming = request.headers.get(REQUEST_ID_HEADER)
        request_id = (
            incoming if incoming and _SAFE_REQUEST_ID.fullmatch(incoming) else uuid4().hex
        )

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
