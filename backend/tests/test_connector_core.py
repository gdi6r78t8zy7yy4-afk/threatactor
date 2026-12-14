"""P3-01 connector framework core (unit tier — no DB, no real network).

SSRF posture is enforced centrally in the base class (ARCH §3 [R6-QA4]): scheme allow-list,
literal + DNS-resolved private/loopback/link-local/metadata refusal, redirect revalidation,
timeout/decompression caps declared on the ABC, bounded backoff for 429/5xx. Negative
fixtures are the acceptance evidence.
"""

from __future__ import annotations

import httpx
import pytest

from app.connectors.base import (
    BaseConnector,
    ConnectorUnavailableError,
    FetchPolicy,
    ResponseTooLargeError,
    SsrfError,
    safe_http_url,
)


class DummyConnector(BaseConnector):
    name = "dummy"

    async def collect(self) -> int:  # pragma: no cover - not exercised here
        return 0


def make(policy: FetchPolicy | None = None, handler=None) -> DummyConnector:
    transport = httpx.MockTransport(handler) if handler else None
    return DummyConnector(policy=policy or FetchPolicy(), transport=transport)


# --------------------------------------------------------------------------- SSRF guard


@pytest.mark.parametrize(
    "url",
    [
        "file:///etc/passwd",
        "ftp://example.com/pub/",
        "http://127.0.0.1/admin",
        "http://localhost:8000/readyz",
        "https://[::1]/x",
        "http://169.254.169.254/latest/meta-data/",  # cloud metadata
        "http://10.0.0.5/internal",
        "http://192.168.1.1/router",
        "http://172.16.3.4/x",
        "http://100.64.0.1/cgnat",
    ],
)
def test_guard_refuses_unsafe_targets(url: str, monkeypatch: pytest.MonkeyPatch) -> None:
    # DNS for hostnames is stubbed; literals must be refused without any lookup at all.
    monkeypatch.setattr(
        "app.connectors.base.socket.getaddrinfo",
        lambda *a, **k: [(2, 1, 6, "", ("127.0.0.1", 0))],
    )
    with pytest.raises(SsrfError):
        safe_http_url(url)


def test_guard_allows_public_host(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "app.connectors.base.socket.getaddrinfo",
        lambda *a, **k: [(2, 1, 6, "", ("93.184.216.34", 0))],
    )
    assert safe_http_url("https://example.com/bundle.json") == "https://example.com/bundle.json"


def test_guard_refuses_host_resolving_to_private(monkeypatch: pytest.MonkeyPatch) -> None:
    # DNS rebinding posture: the RESOLVED address decides, not the hostname.
    monkeypatch.setattr(
        "app.connectors.base.socket.getaddrinfo",
        lambda *a, **k: [(2, 1, 6, "", ("10.1.2.3", 0))],
    )
    with pytest.raises(SsrfError):
        safe_http_url("https://evil.example/x")


# --------------------------------------------------------------------------- caps + backoff


def test_policy_caps_are_bounded() -> None:
    with pytest.raises(ValueError):
        FetchPolicy(timeout_seconds=31)  # ABC cap: never above 30s
    with pytest.raises(ValueError):
        FetchPolicy(max_bytes=0)


async def test_backoff_then_success():
    attempts = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        attempts["n"] += 1
        if attempts["n"] < 3:
            return httpx.Response(429)
        return httpx.Response(200, json={"ok": True})

    conn = make(handler=handler)
    body = await conn.fetch("https://example.com/x")
    assert body == b'{"ok": true}' or b"ok" in body
    assert attempts["n"] == 3


async def test_bounded_retries_then_unavailable():
    attempts = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        attempts["n"] += 1
        return httpx.Response(503)

    conn = make(handler=handler)
    with pytest.raises(ConnectorUnavailableError):
        await conn.fetch("https://example.com/x")
    assert attempts["n"] <= FetchPolicy().max_attempts  # bounded, never infinite


async def test_response_size_cap_enforced():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"x" * (64 * 1024))

    conn = make(policy=FetchPolicy(max_bytes=1024), handler=handler)
    with pytest.raises(ResponseTooLargeError):
        await conn.fetch("https://example.com/big")


async def test_redirect_to_private_target_is_refused(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(
        "app.connectors.base.socket.getaddrinfo",
        lambda *a, **k: [(2, 1, 6, "", ("93.184.216.34", 0))],
    )

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "public.example":
            return httpx.Response(302, headers={"location": "http://127.0.0.1/steal"})
        return httpx.Response(200, content=b"should-never-get-here")

    conn = make(handler=handler)
    with pytest.raises(SsrfError):
        await conn.fetch("https://public.example/start")
