"""CISA Known Exploited Vulnerabilities connector (P3-03).

Top-level garbage → ConnectorDataError (run fails with a summary). Individually broken entries
(missing/malformed CVE id or date) are counted in `skipped` and dropped — the runner turns any
skip count into a 'partial' run. Upserts on cve_id; rows only rewritten when content changed.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import UTC, date, datetime

import httpx
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from app.connectors.base import BaseConnector, FetchPolicy
from app.connectors.errors import ConnectorDataError

SOURCE_NAME = "cisa-kev"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")


@dataclass(frozen=True)
class KevRecord:
    cve_id: str
    vendor: str | None
    product: str | None
    name: str
    date_added: date
    due_date: date | None
    ransomware: bool


def _as_date(raw: object) -> date | None:
    if not isinstance(raw, str):
        return None
    try:
        return date.fromisoformat(raw[:10])
    except ValueError:
        return None


def parse_kev_bundle(bundle: dict) -> tuple[list[KevRecord], int]:  # type: ignore[type-arg]
    if not isinstance(bundle, dict) or "vulnerabilities" not in bundle:
        raise ConnectorDataError("payload is not a KEV catalog (missing 'vulnerabilities')")
    vulns = bundle["vulnerabilities"]
    if not isinstance(vulns, list):
        raise ConnectorDataError("'vulnerabilities' is not a list")

    records: list[KevRecord] = []
    skipped = 0
    for v in vulns:
        cve = v.get("cveID") if isinstance(v, dict) else None
        added = _as_date(v.get("dateAdded")) if isinstance(v, dict) else None
        if not isinstance(cve, str) or not _CVE_RE.match(cve) or added is None:
            skipped += 1
            continue
        records.append(
            KevRecord(
                cve_id=cve,
                vendor=v.get("vendorProject"),
                product=v.get("product"),
                name=str(v.get("vulnerabilityName") or cve),
                date_added=added,
                due_date=_as_date(v.get("dateRequiredToFix")),
                ransomware=str(v.get("knownRansomwareCampaignUse", "")).lower() == "known",
            )
        )
    return records, skipped


class CisaKevConnector(BaseConnector):
    name = "cisa-kev"

    def __init__(
        self,
        engine: AsyncEngine,
        policy: FetchPolicy | None = None,
        transport: httpx.BaseTransport | None = None,
        url: str = KEV_URL,
    ) -> None:
        super().__init__(policy, transport)
        self._engine = engine
        self.url = url
        self.skipped = 0

    async def collect(self) -> int:
        raw = await self.fetch(self.url)
        try:
            bundle = json.loads(raw)
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise ConnectorDataError(f"KEV payload is not valid JSON: {exc}") from exc
        records, skipped = parse_kev_bundle(bundle)
        self.skipped = skipped
        collected_at = datetime.now(UTC)

        async with self._engine.begin() as conn:
            for r in records:
                await conn.execute(_UPSERT, {
                    "cve_id": r.cve_id,
                    "vendor": r.vendor,
                    "product": r.product,
                    "name": r.name,
                    "date_added": r.date_added,
                    "due_date": r.due_date,
                    "ransomware": r.ransomware,
                    "source_name": SOURCE_NAME,
                    "collected_at": collected_at,
                })
        return len(records)


_KEV_UPSERT_SQL = """
    INSERT INTO known_vulnerability (cve_id, vendor, product, name, date_added, due_date,
                                     ransomware, source_name, collected_at)
    VALUES (:cve_id, :vendor, :product, :name, CAST(:date_added AS date), CAST(:due_date AS date),
            :ransomware, :source_name, :collected_at)
    ON CONFLICT (cve_id) DO UPDATE SET
        vendor = EXCLUDED.vendor, product = EXCLUDED.product, name = EXCLUDED.name,
        date_added = EXCLUDED.date_added, due_date = EXCLUDED.due_date,
        ransomware = EXCLUDED.ransomware, source_name = EXCLUDED.source_name,
        collected_at = EXCLUDED.collected_at, updated_at = now()
    WHERE known_vulnerability.name IS DISTINCT FROM EXCLUDED.name
       OR known_vulnerability.ransomware IS DISTINCT FROM EXCLUDED.ransomware
       OR known_vulnerability.due_date IS DISTINCT FROM EXCLUDED.due_date
"""  # fmt: skip

_UPSERT = text(_KEV_UPSERT_SQL)
