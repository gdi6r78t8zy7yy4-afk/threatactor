"""Typed domain errors + error-code registry (ARCHITECTURE §3 core/).

Single source of truth for machine-readable error codes. Services raise these; the central
handler (`app.core.error_handlers`) maps them onto the standard envelope
`{"error": {"code", "message", "details"}}`. Never raise bare exceptions from services.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Any, ClassVar


class ErrorCode(StrEnum):
    """Machine-readable codes for the error envelope's `code` field."""

    VALIDATION_ERROR = "validation_error"
    NOT_FOUND = "not_found"
    CONFLICT = "conflict"
    PERMISSION_DENIED = "permission_denied"
    AUTHENTICATION_REQUIRED = "authentication_required"
    EXTERNAL_SERVICE_ERROR = "external_service_error"
    SERVICE_UNAVAILABLE = "service_unavailable"
    RATE_LIMITED = "rate_limited"
    CSRF_MISSING = "csrf_missing"
    INTERNAL_ERROR = "internal_error"


class AppError(Exception):
    """Base class for all typed domain errors."""

    code: ClassVar[ErrorCode]
    status_code: ClassVar[int] = 400
    default_message: ClassVar[str] = "The request could not be processed."

    def __init__(
        self, message: str | None = None, *, details: dict[str, Any] | None = None
    ) -> None:
        self.message: str = message or self.default_message
        self.details: dict[str, Any] = details or {}
        super().__init__(self.message)


class NotFoundError(AppError):
    code = ErrorCode.NOT_FOUND
    status_code = 404
    default_message = "The requested resource was not found."


class ValidationError(AppError):
    """Boundary validation that pydantic cannot express (e.g. malformed opaque cursors)."""

    code = ErrorCode.VALIDATION_ERROR
    status_code = 422
    default_message = "The request body or parameters failed validation."


class ConflictError(AppError):
    code = ErrorCode.CONFLICT
    status_code = 409
    default_message = "The request conflicts with the current state."


class PermissionDeniedError(AppError):
    code = ErrorCode.PERMISSION_DENIED
    status_code = 403
    default_message = "You do not have permission to perform this action."


class AuthenticationError(AppError):
    code = ErrorCode.AUTHENTICATION_REQUIRED
    status_code = 401
    default_message = "Authentication is required."


class ExternalServiceError(AppError):
    """A dependency (connector upstream, MISP, TAXII...) failed in a way the client may retry."""

    code = ErrorCode.EXTERNAL_SERVICE_ERROR
    status_code = 502
    default_message = "An upstream service failed to respond correctly."


class ServiceUnavailableError(AppError):
    code = ErrorCode.SERVICE_UNAVAILABLE
    status_code = 503
    default_message = "This service is temporarily unavailable."


class RateLimitedError(AppError):
    code = ErrorCode.RATE_LIMITED
    status_code = 429
    default_message = "Too many requests. Slow down."


class CsrfError(AppError):
    """Cookie-authenticated state-changing request without a valid CSRF header (ADR-009)."""

    code = ErrorCode.CSRF_MISSING
    status_code = 403
    default_message = "Missing or invalid X-CSRF-Token header."
