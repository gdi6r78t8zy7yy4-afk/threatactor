"""CISA cybersecurity advisories RSS connector (P3-03).

defusedxml parser (entity expansion / external resource attacks blocked). Unparseable
document → ConnectorDataError;
items without a usable guid are skipped and mark the run partial via `skipped`.
"""

from __future__ import annotations

import contextlib
from dataclasses import dataclass
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime

import httpx
from defusedxml.ElementTree import ParseError, fromstring
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from app.connectors.base import BaseConnector, FetchPolicy
from app.connectors.errors import ConnectorDataError

SOURCE_NAME = "cisa-advisories"
ADVISORIES_URL = "https://www.cisa.gov/cybersecurity-advisories/all.xml"


@dataclass(frozen=True)
class AdvisoryRecord:
    advisory_id: str
    title: str
    url: str | None
    published_at: datetime | None


def parse_advisories_rss(payload: bytes) -> tuple[list[AdvisoryRecord], int]:
    try:
        root = fromstring(payload)
    except ParseError as exc:
        raise ConnectorDataError(f"advisories feed is not valid XML: {exc}") from exc

    records: list[AdvisoryRecord] = []
    skipped = 0
    for item in root.iter("item"):
        guid = (item.findtext("guid") or "").strip().lower()
        title = (item.findtext("title") or "").strip()
        if not guid or not title:
            skipped += 1
            continue
        published_at = None
        pub_raw = item.findtext("pubDate")
        if pub_raw:
            with contextlib.suppress(TypeError, ValueError):
                published_at = parsedate_to_datetime(pub_raw)
        records.append(
            AdvisoryRecord(
                advisory_id=guid,
                title=title,
                url=item.findtext("link"),
                published_at=published_at,
            )
        )
    return records, skipped


class CisaAdvisoriesConnector(BaseConnector):
    name = "cisa-advisories"

    def __init__(
        self,
        engine: AsyncEngine,
        policy: FetchPolicy | None = None,
        transport: httpx.BaseTransport | None = None,
        url: str = ADVISORIES_URL,
    ) -> None:
        super().__init__(policy, transport)
        self._engine = engine
        self.url = url
        self.skipped = 0

    async def collect(self) -> int:
        raw = await self.fetch(self.url)
        records, skipped = parse_advisories_rss(raw)
        self.skipped = skipped
        collected_at = datetime.now(UTC)

        async with self._engine.begin() as conn:
            for r in records:
                await conn.execute(_UPSERT, {
                    "advisory_id": r.advisory_id,
                    "title": r.title,
                    "url": r.url,
                    "published_at": r.published_at,
                    "source_name": SOURCE_NAME,
                    "collected_at": collected_at,
                })
        return len(records)


_UPSERT = text("""
    INSERT INTO advisory (advisory_id, title, url, published_at, source_name, collected_at)
    VALUES (:advisory_id, :title, :url, CAST(:published_at AS timestamptz), :source_name,
            :collected_at)
    ON CONFLICT (advisory_id) DO UPDATE SET
        title = EXCLUDED.title, url = EXCLUDED.url, published_at = EXCLUDED.published_at,
        source_name = EXCLUDED.source_name, collected_at = EXCLUDED.collected_at,
        updated_at = now()
    WHERE advisory.title IS DISTINCT FROM EXCLUDED.title
""")
