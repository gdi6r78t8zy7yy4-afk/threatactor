"""Connector base class (P3-01) — the single enforced HTTP path for all ingestion.

SSRF posture per ARCHITECTURE §3 [R6-QA4]: http(s) only; literal IPs and DNS-resolved
addresses are refused when private/loopback/link-local/metadata/CGNAT/reserved; every redirect
hop is revalidated before the next request (DNS-rebinding defence). Since P8-03 (KI-019) the
decisive check happens at TCP-connect time inside SSRFSafeAsyncTransport: it resolves the host
itself, vetoes ALL returned addresses, then pins the connection to a validated IP (Host header
and sni_hostname preserved so virtual hosting and TLS verification stay correct). safe_http_url
remains as first-line fast-fail. Resource caps — timeout (≤30s), response size, bounded
429/5xx backoff — live on the ABC so no connector can opt out.

Concrete connectors implement `collect()` and use `fetch()`; they must not open their own
clients. The transport assumes GET requests without bodies (all ingestion is GET).
"""

from __future__ import annotations

import asyncio
import ipaddress
import socket
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from urllib.parse import urljoin, urlparse

import httpx

from app.connectors.errors import (  # re-exported: connectors/tests import them from base
    ConnectorError,
    ConnectorUnavailableError,
    ResponseTooLargeError,
    SsrfError,
)

MAX_TIMEOUT_SECONDS = 30.0
_SAFE_SCHEMES = frozenset({"http", "https"})
_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
_CGNAT_V4 = ipaddress.ip_network("100.64.0.0/10")


__all__ = [
    "BaseConnector",
    "FetchPolicy",
    "ConnectorError",
    "ConnectorUnavailableError",
    "ResponseTooLargeError",
    "SsrfError",
    "SSRFSafeAsyncTransport",
    "safe_http_url",
    "ssrf_safe_transport",
]


@dataclass(frozen=True)
class FetchPolicy:
    timeout_seconds: float = 15.0
    max_bytes: int = 8 * 1024 * 1024
    max_attempts: int = 4
    max_redirects: int = 5
    backoff_base_seconds: float = 0.2

    def __post_init__(self) -> None:
        if not 0 < self.timeout_seconds <= MAX_TIMEOUT_SECONDS:
            raise ValueError(f"timeout_seconds must be in (0, {MAX_TIMEOUT_SECONDS}]")
        if self.max_bytes <= 0:
            raise ValueError("max_bytes must be positive")
        if self.max_attempts < 1:
            raise ValueError("max_attempts must be >= 1")


def _ip_forbidden(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or (ip.version == 4 and ip in _CGNAT_V4)
    )


def safe_http_url(url: str) -> str:
    """Validate a target URL against the SSRF policy; returns it unchanged when allowed.

    Hostnames are resolved here so the RESOLVED addresses decide — not the hostname string.
    """
    parsed = urlparse(url)
    if parsed.scheme not in _SAFE_SCHEMES:
        raise SsrfError(f"scheme {parsed.scheme!r} is not allowed")
    host = parsed.hostname
    if not host:
        raise SsrfError("url has no host component")

    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        try:
            infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
        except OSError as exc:  # DNS failure is treated as unsafe, never silently retried here.
            raise SsrfError(f"cannot resolve host {host!r}") from exc
        addresses = {info[4][0] for info in infos}
    else:
        addresses = {str(literal)}

    for raw in addresses:
        ip = ipaddress.ip_address(raw)
        if _ip_forbidden(ip):
            raise SsrfError(f"target address {raw} (host {host!r}) is not publicly routable")
    return url


async def _system_resolver(host: str, port: int) -> list[str]:
    infos = await asyncio.get_running_loop().getaddrinfo(
        host, port, proto=socket.IPPROTO_TCP, type=socket.SOCK_STREAM
    )
    return [str(info[4][0]) for info in infos]


Resolver = Callable[[str, int], Awaitable[list[str]]]


class SSRFSafeAsyncTransport(httpx.AsyncBaseTransport):
    """Resolve → veto ALL addresses → pin the TCP connection to a validated IP (KI-019).

    The resolution inside httpcore happens AFTER any URL-level check, which is exactly the
    DNS-rebinding window. Doing it here means the address we vetted IS the address connected
    to. Any forbidden answer fails closed — mixed public/private A records are refused rather
    than quietly picking the safe one (a resolver that lies once can lie again).
    """

    def __init__(
        self,
        inner: httpx.AsyncBaseTransport | None = None,
        resolver: Resolver | None = None,
    ) -> None:
        self._inner = inner or httpx.AsyncHTTPTransport()
        self._resolver = resolver or _system_resolver

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        host = (request.url.host or "").strip("[]")
        if not host:
            raise SsrfError("transport got a request with no host component")
        scheme = request.url.scheme
        if scheme not in _SAFE_SCHEMES:  # pragma: no cover - fetch() gates this first
            raise SsrfError(f"scheme {scheme!r} is not allowed")
        port = request.url.port or (443 if scheme == "https" else 80)

        try:
            literal = ipaddress.ip_address(host)
        except ValueError:
            addresses = await self._resolver(host, port)
            if not addresses:
                raise SsrfError(f"cannot resolve host {host!r}") from None
        else:
            addresses = [str(literal)]

        for raw in addresses:
            try:
                ip = ipaddress.ip_address(raw)
            except ValueError as exc:  # unparseable resolver answer is unsafe, not a bug to risk
                raise SsrfError(f"resolver returned unparseable address {raw!r}") from exc
            if _ip_forbidden(ip):
                raise SsrfError(
                    f"connect-time veto: {raw} (host {host!r}) is not publicly routable"
                )

        pinned = addresses[0]
        url_host = f"[{pinned}]" if ":" in pinned else pinned
        new_url = request.url.copy_with(host=url_host)
        extensions = dict(request.extensions)
        if scheme == "https":
            # Keep SNI + certificate verification on the ORIGINAL hostname while dialing the IP.
            extensions["sni_hostname"] = host
        new_request = httpx.Request(
            method=request.method,
            url=new_url,
            headers=dict(request.headers),
            extensions=extensions,
        )
        original_authority = request.headers.get("host") or host
        new_request.headers["host"] = original_authority
        return await self._inner.handle_async_request(new_request)

    async def aclose(self) -> None:
        await self._inner.aclose()


def ssrf_safe_transport() -> SSRFSafeAsyncTransport:
    """Production seam — module-level so tests can substitute inner/resolver."""
    return SSRFSafeAsyncTransport()


class BaseConnector:
    name: str = "abstract"

    def __init__(
        self,
        policy: FetchPolicy | None = None,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.policy = policy or FetchPolicy()
        # Test seam only — production connectors pass no transport and get the default.
        self._transport = transport
        # Subclass-set auth headers (e.g. MISP API key). Never logged by this module.
        self._request_headers: dict[str, str] = {}

    async def collect(self) -> int:  # pragma: no cover - abstract
        raise NotImplementedError("connectors implement collect(); return records ingested")

    async def fetch(self, url: str) -> bytes:
        """GET with guard → bounded retry → redirect revalidation loop."""
        current = safe_http_url(url)
        for _ in range(self.policy.max_redirects + 1):
            status, location, body = await self._get_with_backoff(current)
            if status in _REDIRECT_STATUSES and location:
                current = safe_http_url(urljoin(current, location))
                continue
            return body
        raise SsrfError("redirect limit exceeded")

    async def _get_with_backoff(self, url: str) -> tuple[int, str | None, bytes]:
        last_failure = "unknown"
        for attempt in range(self.policy.max_attempts):
            try:
                status, location, body = await self._single_get(url)
            except httpx.TimeoutException:
                last_failure = "timeout"
            except httpx.ConnectError as exc:
                last_failure = f"connect error: {exc}"
            else:
                if status not in (429,) and status < 500:
                    if status >= 400:
                        raise ConnectorUnavailableError(f"HTTP {status} from upstream")
                    return status, location, body
                last_failure = f"HTTP {status}"
            if attempt + 1 < self.policy.max_attempts:
                await asyncio.sleep(self.policy.backoff_base_seconds * (2**attempt))
        raise ConnectorUnavailableError(
            f"upstream unavailable after {self.policy.max_attempts} attempts ({last_failure})"
        )

    async def _single_get(self, url: str) -> tuple[int, str | None, bytes]:
        client_kwargs: dict[str, object] = {
            "follow_redirects": False,
            "timeout": httpx.Timeout(self.policy.timeout_seconds),
            "headers": self._request_headers,
        }
        if self._transport is not None:
            client_kwargs["transport"] = self._transport
        else:
            # P8-03 (KI-019): production path always dials through the connect-time SSRF gate.
            client_kwargs["transport"] = ssrf_safe_transport()
        async with httpx.AsyncClient(**client_kwargs) as client:  # type: ignore[arg-type]  # noqa: SIM117
            async with client.stream("GET", url) as resp:
                if resp.status_code in _REDIRECT_STATUSES:
                    await resp.aread()
                    return resp.status_code, resp.headers.get("location"), b""
                chunks: list[bytes] = []
                total = 0
                async for chunk in resp.aiter_bytes():
                    total += len(chunk)
                    if total > self.policy.max_bytes:
                        raise ResponseTooLargeError(
                            f"response exceeded cap of {self.policy.max_bytes} bytes"
                        )
                    chunks.append(chunk)
                return resp.status_code, None, b"".join(chunks)
