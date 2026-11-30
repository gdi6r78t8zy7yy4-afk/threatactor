"""Error contract (P1-01): standard envelope {error:{code,message,details}} via central handler."""

from __future__ import annotations

import logging

import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient

from app.core.errors import (
    AuthenticationError,
    ConflictError,
    ExternalServiceError,
    NotFoundError,
    PermissionDeniedError,
)

# Probe routes below are test-only surfaces to drive the central handler; they exist on no
# production router.
DOMAIN_CASES = [
    pytest.param(("not_found", 404, "not_found"), id="not-found"),
    pytest.param(("conflict", 409, "conflict"), id="conflict"),
    pytest.param(("permission_denied", 403, "permission_denied"), id="permission-denied"),
    pytest.param(("authentication_required", 401, "authentication_required"), id="authn"),
    pytest.param(("external_service_error", 502, "external_service_error"), id="external"),
]


def _add_probe_routes(app: FastAPI) -> None:
    @app.get("/_probe/domain-error")
    async def domain_error(error: str) -> dict[str, bool]:
        if error == "not_found":
            raise NotFoundError("Actor not found", details={"entity": "actor", "id": "acme-1"})
        if error == "conflict":
            raise ConflictError("Duplicate IOC", details={"field": "value"})
        if error == "permission_denied":
            raise PermissionDeniedError("Insufficient role")
        if error == "authentication_required":
            raise AuthenticationError("Missing session")
        if error == "external_service_error":
            raise ExternalServiceError("Upstream MISP failed")
        return {"ok": True}

    @app.get("/_probe/validate")
    async def validate(limit: int) -> dict[str, bool]:  # limit must be an int query param
        assert limit >= 0
        return {"ok": True}

    @app.get("/_probe/boom")
    async def boom() -> dict[str, bool]:
        raise RuntimeError(f"unhandled internals leaked: {DSN_SECRET}")


DSN_SECRET = "internal-secret-99"


def _assert_envelope_shape(body: object) -> dict[str, object]:
    assert isinstance(body, dict)
    assert set(body.keys()) == {"error"}
    error = body["error"]
    assert isinstance(error, dict)
    assert {"code", "message", "details"} <= set(error.keys())
    return error


@pytest.mark.parametrize("case", DOMAIN_CASES)
async def test_domain_errors_map_to_envelope_and_status(
    app: FastAPI, client: AsyncClient, case: tuple[str, int, str]
) -> None:
    _add_probe_routes(app)
    name, status, code = case

    resp = await client.get("/_probe/domain-error", params={"error": name})

    assert resp.status_code == status
    error = _assert_envelope_shape(resp.json())
    assert error["code"] == code
    assert isinstance(error["message"], str) and error["message"]


async def test_domain_error_details_are_preserved(app: FastAPI, client: AsyncClient) -> None:
    _add_probe_routes(app)

    resp = await client.get("/_probe/domain-error", params={"error": "not_found"})

    assert resp.status_code == 404
    error = _assert_envelope_shape(resp.json())
    assert error["details"] == {"entity": "actor", "id": "acme-1"}


async def test_validation_failure_returns_422_with_field_details(
    app: FastAPI, client: AsyncClient
) -> None:
    _add_probe_routes(app)

    resp = await client.get("/_probe/validate", params={"limit": "not-an-int"})

    assert resp.status_code == 422
    error = _assert_envelope_shape(resp.json())
    assert error["code"] == "validation_error"
    details = error["details"]
    assert isinstance(details, dict)
    fields = details["fields"]
    assert len(fields) >= 1
    first = fields[0]
    assert set(first.keys()) >= {"loc", "msg", "type"}
    assert first["loc"] == ["query", "limit"]


async def test_missing_required_query_param_422(app: FastAPI, client: AsyncClient) -> None:
    _add_probe_routes(app)

    resp = await client.get("/_probe/validate")

    assert resp.status_code == 422
    error = _assert_envelope_shape(resp.json())
    fields = error["details"]["fields"]
    assert any(f["loc"] == ["query", "limit"] for f in fields)


async def test_unhandled_exception_generic_500_no_internals(
    app: FastAPI, caplog: pytest.LogCaptureFixture
) -> None:
    _add_probe_routes(app)
    # The ASGI error middleware re-raises after responding; httpx must not propagate it here.
    transport = ASGITransport(app=app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://scaffold.test") as ac:
        with caplog.at_level(logging.ERROR):
            resp = await ac.get("/_probe/boom", headers={"X-Request-ID": "probe-req-1"})

    assert resp.status_code == 500
    error = _assert_envelope_shape(resp.json())
    assert error["code"] == "internal_error"
    assert DSN_SECRET not in resp.text
    assert "RuntimeError" not in resp.text
    assert "Traceback" not in resp.text

    # Traceback + request id belong in the structured log record, not the response.
    records = [r for r in caplog.records if getattr(r, "request_id", None) == "probe-req-1"]
    assert records, "unhandled exception must be logged with the request id"
    assert any(r.levelno >= logging.ERROR and r.exc_info is not None for r in records)


async def test_healthz_404_route_not_found_also_enveloped(
    app: FastAPI, client: AsyncClient
) -> None:
    """Even framework 404s must speak the envelope language."""
    resp = await client.get("/api/v1/definitely-not-here")

    assert resp.status_code == 404
    error = _assert_envelope_shape(resp.json())
    assert error["code"] == "not_found"
