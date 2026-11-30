"""Request-id contract (P1-01): responses carry X-Request-ID; client value echoed/sanitised."""

from __future__ import annotations

import re

from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient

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


async def test_illegal_characters_not_echoed(client: AsyncClient) -> None:
    """QA-03: character-class guard — unsafe client ids are replaced, never echoed verbatim."""
    resp = await client.get("/api/v1/healthz", headers={"X-Request-ID": "bad id\nwith evil"})
    rid = resp.headers.get("x-request-id", "")
    assert HEX32.match(rid), f"illegal client value must be replaced by generated id, got {rid!r}"


async def test_unhandled_500_carries_request_id(app: FastAPI) -> None:
    """QA-02: even the generic 500 response must carry X-Request-ID for log correlation."""

    @app.get("/_probe/rid-boom")
    async def boom() -> dict[str, bool]:
        raise RuntimeError("forced unhandled failure")

    transport = ASGITransport(app=app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://scaffold.test") as ac:
        resp = await ac.get("/_probe/rid-boom", headers={"X-Request-ID": "trace-acme-500"})
    assert resp.status_code == 500
    assert resp.headers.get("x-request-id") == "trace-acme-500"
