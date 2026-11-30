"""Request-id contract (P1-01): every response carries X-Request-ID; client value echoed/sanitised."""

from __future__ import annotations

import re

from httpx import AsyncClient

HEX32 = re.compile(r"^[0-9a-f]{32}$")


async def test_generated_when_absent(client: AsyncClient) -> None:
    resp = await client.get("/api/v1/healthz")
    rid = resp.headers.get("x-request-id", "")
    assert HEX32.match(rid), f"expected generated hex request id, got {rid!r}"


async def test_client_supplied_value_echoed(client: AsyncClient) -> None:
    resp = await client.get("/api/v1/healthz", headers={"X-Request-ID": "trace-acme-001"})
    assert resp.headers.get("x-request-id") == "trace-acme-001"


async def test_overlong_client_value_is_truncated(client: AsyncClient) -> None:
    """Client-supplied tracing headers are hostile input — cap, don't trust."""
    resp = await client.get("/api/v1/healthz", headers={"X-Request-ID": "x" * 500})
    rid = resp.headers.get("x-request-id", "")
    assert 0 < len(rid) <= 128
