"""FIRST EPSS connector (P3-04) — exploitation probability into cve_enrichment.

Pages the EPSS model dump by offset until total is reached or max_pages (safety cap) hits.
Only the EPSS field group is written; CVSS columns of existing rows are never touched
(per-field lineage). Malformed entries are skipped and mark the run partial via `skipped`.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import UTC, datetime

import httpx
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from app.connectors.base import BaseConnector, FetchPolicy
from app.connectors.errors import ConnectorDataError

SOURCE_NAME = "first-epss"
EPSS_URL = "https://api.first.org/data/v1/epss?limit=500"

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")


@dataclass(frozen=True)
class EpssRecord:
    cve_id: str
    epss: float
    percentile: float


def parse_epss_page(payload: dict) -> tuple[list[EpssRecord], int]:  # type: ignore[type-arg]
    data = payload.get("data") if isinstance(payload, dict) else None
    total = payload.get("total") if isinstance(payload, dict) else None
    if not isinstance(data, list) or not isinstance(total, int):
        raise ConnectorDataError("payload is not an EPSS page (missing data/total)")

    records: list[EpssRecord] = []
    for e in data:
        if not isinstance(e, dict):
            continue
        cid = str(e.get("cve", ""))
        try:
            epss = float(e.get("epss"))  # type: ignore[arg-type]
            pct = float(e.get("percent", e.get("percentile")))  # type: ignore[arg-type]
        except (TypeError, ValueError):
            continue
        if not _CVE_RE.match(cid) or not 0.0 <= epss <= 1.0 or not 0.0 <= pct <= 1.0:
            continue
        records.append(EpssRecord(cid, epss, pct))
    return records, total


class EpssConnector(BaseConnector):
    name = "first-epss"

    def __init__(
        self,
        engine: AsyncEngine,
        policy: FetchPolicy | None = None,
        transport: httpx.BaseTransport | None = None,
        url: str = EPSS_URL,
        max_pages: int = 60,
    ) -> None:
        super().__init__(policy, transport)
        self._engine = engine
        self.url = url
        self.max_pages = max_pages
        self.skipped = 0

    async def collect(self) -> int:
        collected_at = datetime.now(UTC)
        processed = 0
        offset = 0

        async with self._engine.begin() as conn:
            for _ in range(self.max_pages):
                sep = "&" if "?" in self.url else "?"
                raw = await self.fetch(f"{self.url}{sep}offset={offset}")
                try:
                    payload = json.loads(raw)
                except (json.JSONDecodeError, UnicodeDecodeError) as exc:
                    raise ConnectorDataError(f"EPSS payload is not valid JSON: {exc}") from exc
                records, total = parse_epss_page(payload)
                for r in records:
                    await conn.execute(_UPSERT, {
                        "cve_id": r.cve_id,
                        "epss": r.epss,
                        "percentile": r.percentile,
                        "source_name": SOURCE_NAME,
                        "collected_at": collected_at,
                    })
                processed += len(records)
                fetched = len(payload["data"])
                self.skipped += fetched - len(records)
                offset += fetched
                if fetched == 0 or offset >= total:
                    break
        return processed


_UPSERT = text("""
    INSERT INTO cve_enrichment (cve_id, epss, epss_percentile, epss_source, epss_collected_at)
    VALUES (:cve_id, CAST(:epss AS double precision), CAST(:percentile AS double precision),
            :source_name, :collected_at)
    ON CONFLICT (cve_id) DO UPDATE SET
        epss = EXCLUDED.epss, epss_percentile = EXCLUDED.epss_percentile,
        epss_source = EXCLUDED.epss_source, epss_collected_at = EXCLUDED.epss_collected_at,
        updated_at = now()
    WHERE cve_enrichment.epss IS DISTINCT FROM EXCLUDED.epss
       OR cve_enrichment.epss_percentile IS DISTINCT FROM EXCLUDED.epss_percentile
""")
