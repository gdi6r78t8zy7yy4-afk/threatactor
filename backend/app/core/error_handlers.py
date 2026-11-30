"""Central exception handlers — every error leaves the API as the standard envelope:

    {"error": {"code": "...", "message": "...", "details": {...}}}

Unhandled exceptions return a generic 500; the traceback is logged (structured, with request id)
and never reaches the client.
"""

from __future__ import annotations

import logging
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.core.errors import AppError, ErrorCode
from app.core.request_context import REQUEST_ID_HEADER, get_request_id

logger = logging.getLogger("app.errors")

_STATUS_CODE_MAP: dict[int, ErrorCode] = {
    401: ErrorCode.AUTHENTICATION_REQUIRED,
    403: ErrorCode.PERMISSION_DENIED,
    404: ErrorCode.NOT_FOUND,
    409: ErrorCode.CONFLICT,
    422: ErrorCode.VALIDATION_ERROR,
    429: ErrorCode.RATE_LIMITED,
}


def _envelope(
    code: str, message: str, details: dict[str, Any] | None = None
) -> dict[str, dict[str, Any]]:
    return {"error": {"code": code, "message": message, "details": details or {}}}


async def app_error_handler(request: Request, exc: Exception) -> JSONResponse:
    if not isinstance(exc, AppError):  # defensive; registered for AppError explicitly
        return await unhandled_exception_handler(request, exc)
    return JSONResponse(
        status_code=exc.status_code,
        content=_envelope(exc.code.value, exc.message, exc.details),
    )


async def validation_error_handler(request: Request, exc: Exception) -> JSONResponse:
    if not isinstance(exc, RequestValidationError):  # defensive; registered for it explicitly
        return await unhandled_exception_handler(request, exc)
    fields = [
        {
            "loc": [str(part) for part in error.get("loc", [])],
            "msg": str(error.get("msg", "")),
            "type": str(error.get("type", "")),
        }
        for error in exc.errors()
    ]
    return JSONResponse(
        status_code=422,
        content=_envelope(
            ErrorCode.VALIDATION_ERROR.value, "Request validation failed.", {"fields": fields}
        ),
    )


async def http_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    if not isinstance(exc, StarletteHTTPException):  # defensive; registered for it explicitly
        return await unhandled_exception_handler(request, exc)
    code = _STATUS_CODE_MAP.get(exc.status_code)
    message = exc.detail if isinstance(exc.detail, str) else "Request failed."
    return JSONResponse(
        status_code=exc.status_code,
        content=_envelope(code.value if code else f"http_{exc.status_code}", message),
    )


async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    request_id = request.scope.get("request_id") or get_request_id()
    logger.error(
        "request.unhandled_error",
        extra={"request_id": request_id, "path": request.url.path},
        exc_info=exc,
    )
    return JSONResponse(
        status_code=500,
        content=_envelope(ErrorCode.INTERNAL_ERROR.value, "An internal server error occurred."),
        # QA-02: unhandled exceptions unwind past RequestIDMiddleware's response header step,
        # so the 500 itself must carry the id that correlates it with the structured log line.
        headers={REQUEST_ID_HEADER: request_id} if request_id else None,
    )


def register_error_handlers(app: FastAPI) -> None:
    app.add_exception_handler(AppError, app_error_handler)
    app.add_exception_handler(RequestValidationError, validation_error_handler)
    app.add_exception_handler(StarletteHTTPException, http_exception_handler)
    app.add_exception_handler(Exception, unhandled_exception_handler)
