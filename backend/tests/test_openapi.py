"""OpenAPI contract (P1-01): schema served at /openapi.json — input for the P1-05 authz matrix."""

from __future__ import annotations

from httpx import AsyncClient


async def test_openapi_served_with_health_paths(client: AsyncClient) -> None:
    resp = await client.get("/openapi.json")

    assert resp.status_code == 200
    schema = resp.json()
    assert schema["info"]["title"]
    paths = schema["paths"]
    assert "/api/v1/healthz" in paths
    assert "/api/v1/readyz" in paths


async def test_openapi_declares_readiness_status_codes(client: AsyncClient) -> None:
    resp = await client.get("/openapi.json")

    readyz = resp.json()["paths"]["/api/v1/readyz"]["get"]
    assert {"200", "503"} <= set(readyz["responses"].keys())
