"""P7-01 SSRF probe suite — unit tier, no services required.

Connectors fetch attacker-influenced URLs (TAXII/MISP endpoints). The shared cap in
app.connectors.base must refuse every target class below REGARDLESS of which connector asks,
so a future connector cannot reintroduce the flaw by forgetting to call safe_http_url:
fetch() enforces it on first hop AND revalidates every redirect.

Known residual (KI-019): resolution happens at validation time; httpx resolves again at
connect time — a DNS-rebinding window exists between check and socket. Documented, not hidden.
"""

from __future__ import annotations

import socket

import httpx
import pytest

from app.connectors.base import BaseConnector, FetchPolicy, SsrfError, safe_http_url


class ProbeConnector(BaseConnector):
    name = "ssrf-probe"

    def __init__(self, handler=None) -> None:  # type: ignore[no-untyped-def]
        super().__init__(FetchPolicy(max_attempts=1), httpx.MockTransport(handler))


BLOCKED_URLS = [
    pytest.param("http://169.254.169.254/latest/meta-data/", id="aws-metadata"),
    pytest.param("http://127.0.0.1:8000/api/v1/users", id="loopback-self-call"),
    pytest.param("http://[::1]/x", id="ipv6-loopback"),
    pytest.param("http://10.0.0.5/x", id="rfc1918-10"),
    pytest.param("http://192.168.1.1/x", id="rfc1918-192"),
    pytest.param("http://172.16.3.4/x", id="rfc1918-172"),
    pytest.param("http://100.64.0.1/x", id="cgnat"),
    pytest.param("http://0.0.0.0/x", id="unspecified"),
    # userinfo must not distract the cap from the REAL host (urlparse.hostname is post-@)
    pytest.param("http://admin@127.0.0.1/x", id="userinfo-hiding-loopback"),
    pytest.param("file:///etc/passwd", id="scheme-file"),
    pytest.param("gopher://evil.example/x", id="scheme-gopher"),
    pytest.param("ftp://host.example/x", id="scheme-ftp"),
]


@pytest.mark.parametrize("url", BLOCKED_URLS)
def test_safe_http_url_refuses_blocked_targets(url: str) -> None:
    with pytest.raises(SsrfError):
        safe_http_url(url)


def test_hostname_resolving_to_loopback_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    """The RESOLVED address decides — a friendly hostname hiding 127.0.0.1 must not pass."""

    def fake_getaddrinfo(*args, **kwargs):  # type: ignore[no-untyped-def]
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 80))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    with pytest.raises(SsrfError):
        safe_http_url("http://friendly.example.org/taxii")


def test_public_target_is_allowed_sanity_check() -> None:
    # Over-blocking would break every real feed; the cap must still let public hosts through.
    assert safe_http_url("https://93.184.215.240/feed") == "https://93.184.215.240/feed"


async def test_redirect_into_metadata_range_is_blocked() -> None:
    """A public server redirecting to link-local metadata is the classic SSRF pivot."""
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        return httpx.Response(302, headers={"location": "http://169.254.169.254/latest/meta-data/"})

    conn = ProbeConnector(handler=handler)
    with pytest.raises(SsrfError):
        await conn.fetch("https://93.184.215.240/redirect")
    assert seen == ["https://93.184.215.240/redirect"]  # second hop never reached the wire


async def test_redirect_chain_beyond_limit_is_blocked() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"location": "https://93.184.215.240/again"})

    conn = ProbeConnector(handler=handler)
    with pytest.raises(SsrfError):
        await conn.fetch("https://93.184.215.240/start")
