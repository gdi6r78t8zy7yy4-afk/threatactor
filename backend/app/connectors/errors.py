"""Connector exception hierarchy (P3-01/P3-03). Kept in its own module so concrete connectors
can raise without importing the HTTP machinery from base."""

from __future__ import annotations


class ConnectorError(Exception):
    """Base for all connector failures."""


class SsrfError(ConnectorError):
    """Target refused by the SSRF guard (scheme, host or resolved address)."""


class ResponseTooLargeError(ConnectorError):
    """Upstream exceeded the configured decompression/response cap."""


class ConnectorUnavailableError(ConnectorError):
    """Upstream errored persistently (4xx/5xx after bounded retries) or timed out."""


class ConnectorDataError(ConnectorError):
    """Payload could not be parsed at all — a malformed document, not a transient failure."""
