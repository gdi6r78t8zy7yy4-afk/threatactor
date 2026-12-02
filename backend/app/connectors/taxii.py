"""TAXII 2.1 client foundation (P3-05).

Discovery + single-page collection fetch with strict STIX 2.1 bundle validation. This is a
client layer only — persistence of fetched bundles lands when a consumer needs it (MISP/TAXII
evidence mapping follows the same external_ref idempotency pattern as misp.py).

All HTTP goes through BaseConnector's guarded path (SSRF caps, bounded backoff) via composition;
pagination over large collections is deliberately out of scope for the foundation.
"""

from __future__ import annotations

import json
from typing import Any

import httpx

from app.connectors.base import BaseConnector, FetchPolicy
from app.connectors.errors import ConnectorDataError


def validate_stix_bundle(payload: object) -> list[dict[str, Any]]:
    """Return the bundle's objects or raise ConnectorDataError — never a partial accept."""
    if not isinstance(payload, dict):
        raise ConnectorDataError("payload is not a STIX bundle (not an object)")
    if payload.get("type") != "bundle":
        raise ConnectorDataError("payload is not a STIX bundle (type != 'bundle')")
    if payload.get("spec_version") != "2.1":
        raise ConnectorDataError(
            f"unsupported STIX spec_version {payload.get('spec_version')!r} (expected '2.1')"
        )
    objects = payload.get("objects")
    if not isinstance(objects, list):
        raise ConnectorDataError("STIX bundle has no 'objects' list")
    return [o for o in objects if isinstance(o, dict)]


class _Fetcher(BaseConnector):
    """BaseConnector with no collect() — reused purely for the guarded HTTP path."""

    name = "taxii-http"

    async def collect(self) -> int:  # pragma: no cover - never invoked
        raise NotImplementedError("TaxiiClient exposes discover()/get_collection_objects()")


class TaxiiClient:
    def __init__(
        self,
        base_url: str,
        policy: FetchPolicy | None = None,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self._fetcher = _Fetcher(policy, transport)

    async def discover(self) -> dict[str, Any]:
        """GET the TAXII root; validate discovery info shape."""
        payload = json.loads(await self._fetcher.fetch(f"{self.base_url}/"))
        if (
            not isinstance(payload, dict)
            or not isinstance(payload.get("title"), str)
            or not isinstance(payload.get("collections"), list)
        ):
            raise ConnectorDataError("payload is not a valid TAXII 2.1 discovery response")
        return payload

    async def get_collection_objects(self, collection_id: str) -> list[dict[str, Any]]:
        """Fetch one page of a collection and validate it as a STIX 2.1 bundle."""
        raw = await self._fetcher.fetch(f"{self.base_url}/collections/{collection_id}/objects")
        try:
            payload = json.loads(raw)
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise ConnectorDataError(f"TAXII collection payload is not valid JSON: {exc}") from exc
        return validate_stix_bundle(payload)
