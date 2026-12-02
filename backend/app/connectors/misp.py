"""MISP REST ingestion connector (P3-05).

Events → one evidence row each (external_ref 'misp:<uuid>' for idempotent re-ingest) under a
single source per MISP instance. TLP markings are preserved from event tags (tlp:clear|green|
amber|red); unmarked events default to CLEAR, matching the schema default — never silently
elevated or downgraded. The API key travels only in the Authorization header and is never
interpolated into exceptions, logs or run summaries.
"""

from __future__ import annotations

import contextlib
import json
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from urllib.parse import urlparse

import httpx
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from app.connectors.base import BaseConnector, FetchPolicy
from app.connectors.errors import ConnectorDataError

_TLP_RE = re.compile(r"^tlp:(clear|green|amber|red)$", re.IGNORECASE)


@dataclass(frozen=True)
class MispAttribute:
    atype: str
    value: str
    comment: str


@dataclass(frozen=True)
class MispEvent:
    uuid: str
    info: str
    published_at: datetime | None
    tlp_marking: str  # enum value: CLEAR|GREEN|AMBER|RED
    org: str | None
    attributes: list[MispAttribute] = field(default_factory=list)


def parse_misp_events(payload: dict) -> list[MispEvent]:  # type: ignore[type-arg]
    response = payload.get("response") if isinstance(payload, dict) else None
    if not isinstance(response, list):
        raise ConnectorDataError("payload is not a MISP events response (missing 'response' list)")

    events: list[MispEvent] = []
    for item in response:
        ev = item.get("Event") if isinstance(item, dict) else None
        if not isinstance(ev, dict):
            continue
        uuid = str(ev.get("uuid", ""))
        info = str(ev.get("info", "")).strip()
        if not uuid or not info:
            continue

        tlp = "CLEAR"
        for tag in ev.get("Tag") or []:
            name = str(tag.get("name", "")) if isinstance(tag, dict) else ""
            m = _TLP_RE.match(name)
            if m:
                tlp = m.group(1).upper()

        published_at = None
        raw_ts = ev.get("publish_timestamp") or ev.get("timestamp")
        if raw_ts is not None:
            with contextlib.suppress(TypeError, ValueError):
                published_at = datetime.fromtimestamp(int(str(raw_ts)), tz=UTC)

        orgc = ev.get("Orgc")
        org = str(orgc["name"]) if isinstance(orgc, dict) and orgc.get("name") else None

        attrs = [
            MispAttribute(
                atype=str(a.get("type", "")),
                value=str(a.get("value", "")),
                comment=str(a.get("comment", "") or ""),
            )
            for a in (ev.get("Attribute") or [])
            if isinstance(a, dict) and a.get("value")
        ]
        events.append(
            MispEvent(
                uuid=uuid, info=info, published_at=published_at,
                tlp_marking=tlp, org=org, attributes=attrs,
            )
        )
    return events


class MispConnector(BaseConnector):
    name = "misp"

    def __init__(
        self,
        engine: AsyncEngine,
        url: str,
        api_key: str,
        policy: FetchPolicy | None = None,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        super().__init__(policy, transport)
        # Key lives only in the header dict; base never logs headers.
        self._request_headers = {"Authorization": api_key, "Accept": "application/json"}
        self._engine = engine
        self.url = url.rstrip("/")

    async def collect(self) -> int:
        raw = await self.fetch(f"{self.url}/events")
        try:
            payload = json.loads(raw)
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise ConnectorDataError(f"MISP payload is not valid JSON: {exc}") from exc
        events = parse_misp_events(payload)

        host = urlparse(self.url).hostname or self.url
        async with self._engine.begin() as conn:
            row = (
                await conn.execute(_SOURCE_SELECT, {"url": self.url})
            ).mappings().first()
            if row is None:
                row = (
                    await conn.execute(
                        _SOURCE_INSERT, {"publisher": f"MISP ({host})", "url": self.url}
                    )
                ).mappings().one()
            source_id = str(row["id"])

            for e in events:
                attr_summary = ", ".join(
                    dict.fromkeys(a.atype for a in e.attributes)
                ) or "no attributes"
                await conn.execute(_EVIDENCE_UPSERT, {
                    "external_ref": f"misp:{e.uuid}",
                    "summary": e.info[:500],
                    "description": (
                        f"MISP event {e.uuid} from {e.org or 'unknown org'}; attributes: "
                        f"{attr_summary}; {len(e.attributes)} total"
                    ),
                    "source_id": source_id,
                    "tlp_marking": e.tlp_marking,
                    "observation_time": e.published_at,
                })
        return len(events)


_SOURCE_SELECT = text("SELECT id FROM source WHERE url = :url LIMIT 1")

_SOURCE_INSERT = text("""
    INSERT INTO source (publisher, kind, url)
    VALUES (:publisher, 'osint', :url) RETURNING id
""")

_EVIDENCE_UPSERT = text("""
    INSERT INTO evidence (external_ref, summary, description, source_id, tlp_marking,
                          observation_time)
    VALUES (:external_ref, :summary, :description, CAST(:source_id AS uuid),
            CAST(:tlp_marking AS tlp_marking), CAST(:observation_time AS timestamptz))
    ON CONFLICT (external_ref) DO UPDATE SET
        summary = EXCLUDED.summary, description = EXCLUDED.description,
        tlp_marking = EXCLUDED.tlp_marking, observation_time = EXCLUDED.observation_time
""")
