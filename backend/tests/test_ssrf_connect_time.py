"""P8-03 (KI-019): SSRF defence at TCP-connect time, not just URL-validation time.

safe_http_url resolves DNS during validation — an attacker with a fast-cycling DNS record can
rebind public→private between that resolution and httpx's own connect-time resolution. Fix:
SSRFSafeAsyncTransport re-checks every resolved address against the veto list at connect time,
pins the connection to a validated IP (Host header + sni_hostname preserved for correct TLS).

Unit tier: fake resolvers, stub inner transport — no sockets leave the process.
"""

from __future__ import annotations

import socket
from typing import Any

import httpx
import pytest

from app.connectors import base as connector_base
from app.connectors.base import BaseConnector, SsrfError


class _StubInner(httpx.AsyncBaseTransport):
    """Stands in for AsyncHTTPTransport; records what it was asked to connect to."""

    def __init__(self, body: bytes = b"ok") -> None:
        self.requests: list[httpx.Request] = []
        self.body = body

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        return httpx.Response(200, content=self.body)


def _fake_resolver(mapping: dict[str, list[str]]) -> Any:
    calls: list[tuple[str, int]] = []

    async def resolve(host: str, port: int) -> list[str]:
        calls.append((host, port))
        return mapping[host]

    resolve.calls = calls  # type: ignore[attr-defined]
    return resolve


def _transport(inner: _StubInner, resolver: Any) -> Any:
    from app.connectors.base import SSRFSafeAsyncTransport

    return SSRFSafeAsyncTransport(inner=inner, resolver=resolver)


class _Probe(BaseConnector):
    name = "p803-probe"

    async def collect(self) -> int:  # pragma: no cover - unused
        return 0


async def test_rebind_public_to_private_refused_at_connect(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The KI-019 scenario: URL validation sees a public A record; connect-time resolution
    (the attacker's second answer) is private. Must be refused before any TCP SYN."""
    public_answer = [(2, 1, 6, "", ("93.184.216.34", 0))]
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: public_answer)
    inner = _StubInner()
    rebinding = _fake_resolver({"rebind.evil": ["10.0.0.5"]})
    monkeypatch.setattr(
        connector_base, "ssrf_safe_transport", lambda: _transport(inner, rebinding), raising=False
    )
    with pytest.raises(SsrfError):
        await _Probe().fetch("https://rebind.evil/feed.json")
    assert inner.requests == [], "inner transport was reached — connection would have been made"


async def test_decimal_ip_form_refused() -> None:
    """getaddrinfo('167772161') resolves via inet_aton to 10.0.0.1; connect-time check of the
    RESOLVED address catches forms safe_http_url's literal parse waves through."""
    inner = _StubInner()
    resolver = _fake_resolver({"167772161": ["10.0.0.1"]})
    t = _transport(inner, resolver)
    with pytest.raises(SsrfError):
        await t.handle_async_request(httpx.Request("GET", "http://167772161/admin"))
    assert inner.requests == []


async def test_ipv6_mapped_loopback_and_link_local_refused() -> None:
    resolver = _fake_resolver(
        {"v6map.evil": ["::ffff:127.0.0.1"], "ll.evil": ["fe80::1"]},
    )
    t = _transport(_StubInner(), resolver)
    for host in ("v6map.evil", "ll.evil"):
        with pytest.raises(SsrfError):
            await t.handle_async_request(httpx.Request("GET", f"http://{host}/"))


async def test_mixed_a_records_fail_closed() -> None:
    """One public + one private answer ⇒ refuse entirely; never silently pick the safe one."""
    resolver = _fake_resolver({"mixed.evil": ["93.184.216.34", "127.0.0.1"]})
    t = _transport(_StubInner(), resolver)
    with pytest.raises(SsrfError):
        await t.handle_async_request(httpx.Request("GET", "https://mixed.evil/x"))


async def test_public_target_pinned_with_host_and_sni_preserved() -> None:
    inner = _StubInner(body=b"payload")
    resolver = _fake_resolver({"api.example.com": ["93.184.216.34"]})
    t = _transport(inner, resolver)
    resp = await t.handle_async_request(httpx.Request("GET", "https://api.example.com/v1/feed"))
    assert resp.status_code == 200
    assert (await resp.aread()) == b"payload"
    sent = inner.requests[0]
    assert resolver.calls == [("api.example.com", 443)]
    assert sent.url.host == "93.184.216.34", "connection must be pinned to the validated IP"
    assert sent.headers["host"] == "api.example.com", "virtual hosting / vhosts must keep working"
    assert sent.extensions.get("sni_hostname") == "api.example.com", "TLS SNI + cert check on name"


async def test_literal_ip_targets_checked_without_resolver() -> None:
    resolver = _fake_resolver({})  # any call would KeyError — proves none happens
    t = _transport(_StubInner(), resolver)
    resp = await t.handle_async_request(httpx.Request("GET", "http://8.8.8.8/x"))
    assert resp.status_code == 200
    with pytest.raises(SsrfError):
        await t.handle_async_request(httpx.Request("GET", "http://169.254.169.254/latest/meta-data/"))


async def test_base_connector_wires_ssrf_transport_by_default(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """No explicit transport ⇒ BaseConnector must route through ssrf_safe_transport()."""
    inner = _StubInner()
    resolver = _fake_resolver({"api.example.com": ["93.184.216.34"]})
    monkeypatch.setattr(connector_base, "ssrf_safe_transport", lambda: _transport(inner, resolver))
    body = await _Probe().fetch("https://api.example.com/x")
    assert body == b"ok"
    assert inner.requests and inner.requests[0].url.host == "93.184.216.34"
