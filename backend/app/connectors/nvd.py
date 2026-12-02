"""NVD CVE enrichment connector (P3-04) — CVSS v3.x score/vector into cve_enrichment.

Pages the NVD 2.0 API by startIndex until totalResults is reached; transient 5xx/429 are
absorbed by the base FetchPolicy backoff (NVD answers rate limiting with 503). Only the CVSS
field group is written — EPSS columns of existing rows are never touched (per-field lineage).
Entries without a valid CVE id or any CVSS v3 metric are skipped and mark the run partial.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from urllib.parse import urlencode

import httpx
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from app.connectors.base import BaseConnector, FetchPolicy
from app.connectors.errors import ConnectorDataError

SOURCE_NAME = "nvd"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
_PAGE_SIZE = 500

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")


@dataclass(frozen=True)
class NvdRecord:
    cve_id: str
    cvss_vector: str
    cvss_score: float


def parse_nvd_page(payload: dict) -> tuple[list[NvdRecord], int]:  # type: ignore[type-arg]
    vulns = payload.get("vulnerabilities") if isinstance(payload, dict) else None
    total = payload.get("totalResults") if isinstance(payload, dict) else None
    if not isinstance(vulns, list) or not isinstance(total, int):
        raise ConnectorDataError(
            "payload is not an NVD 2.0 page (missing vulnerabilities/totalResults)"
        )

    records: list[NvdRecord] = []
    for v in vulns:
        cve = v.get("cve") if isinstance(v, dict) else None
        if not isinstance(cve, dict):
            continue
        cid = str(cve.get("id", ""))
        if not _CVE_RE.match(cid):
            continue
        metrics = cve.get("metrics") or {}
        # Prefer the newer metric schema; fall back to 3.0 only when 3.1 is absent.
        for key in ("cvssMetricV31", "cvssMetricV30"):
            entries = metrics.get(key)
            if isinstance(entries, list) and entries:
                data = entries[0].get("cvssData", {})
                vector, score = str(data.get("vectorString", "")), data.get("baseScore")
                if vector.startswith("CVSS:3.") and isinstance(score, (int, float)):
                    records.append(NvdRecord(cid, vector, float(score)))
                break
    return records, total


class NvdConnector(BaseConnector):
    name = "nvd"

    def __init__(
        self,
        engine: AsyncEngine,
        policy: FetchPolicy | None = None,
        transport: httpx.BaseTransport | None = None,
        url: str = NVD_URL,
        lookback_days: int = 30,
    ) -> None:
        super().__init__(policy, transport)
        self._engine = engine
        self.url = url
        self.lookback_days = lookback_days
        self.skipped = 0

    async def collect(self) -> int:
        now = datetime.now(UTC)
        base_query = {
            "lastModStartDate": (now - timedelta(days=self.lookback_days)).strftime(
                "%Y-%m-%dT%H:%M:%S.%fZ"
            ),
            "lastModEndDate": now.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
            "resultsPerPage": str(_PAGE_SIZE),
        }
        collected_at = datetime.now(UTC)
        total_seen = 0
        processed = 0
        start_index = 0

        async with self._engine.begin() as conn:
            while True:
                query = urlencode({**base_query, "startIndex": start_index})
                raw = await self.fetch(f"{self.url}?{query}")
                try:
                    payload = json.loads(raw)
                except (json.JSONDecodeError, UnicodeDecodeError) as exc:
                    raise ConnectorDataError(f"NVD payload is not valid JSON: {exc}") from exc
                records, total_seen = parse_nvd_page(payload)
                for r in records:
                    await conn.execute(_UPSERT, {
                        "cve_id": r.cve_id,
                        "cvss_vector": r.cvss_vector,
                        "cvss_score": r.cvss_score,
                        "source_name": SOURCE_NAME,
                        "collected_at": collected_at,
                    })
                processed += len(records)
                # Advance by the page's raw entry count (unscored entries still consume a slot).
                fetched = len(payload["vulnerabilities"])
                self.skipped += fetched - len(records)
                if fetched == 0 or start_index + fetched >= total_seen:
                    break
                start_index += fetched
        return processed


_UPSERT = text("""
    INSERT INTO cve_enrichment (cve_id, cvss_vector, cvss_score, cvss_source, cvss_collected_at)
    VALUES (:cve_id, :cvss_vector, CAST(:cvss_score AS double precision), :source_name,
            :collected_at)
    ON CONFLICT (cve_id) DO UPDATE SET
        cvss_vector = EXCLUDED.cvss_vector, cvss_score = EXCLUDED.cvss_score,
        cvss_source = EXCLUDED.cvss_source, cvss_collected_at = EXCLUDED.cvss_collected_at,
        updated_at = now()
    WHERE cve_enrichment.cvss_vector IS DISTINCT FROM EXCLUDED.cvss_vector
       OR cve_enrichment.cvss_score IS DISTINCT FROM EXCLUDED.cvss_score
""")
