"""P3-03 CISA KEV + advisories connectors (integration tier).

Natural-key dedup proven by re-run; malformed payloads must not crash the run — a garbage
top-level document fails the collection_run with an error summary, while individually broken
entries are skipped and mark the run partial. Live smoke proves the real KEV feed lands.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path

import asyncpg
import httpx
import pytest
from db_utils import dsn, fresh_database, pg_params, skip_on_unavailable, skip_without_dns
from sqlalchemy.ext.asyncio import create_async_engine

from app.connectors.cisa_advisories import CisaAdvisoriesConnector
from app.connectors.cisa_kev import CisaKevConnector, parse_kev_bundle
from app.connectors.errors import ConnectorDataError
from app.connectors.runner import run_connector

pytestmark = pytest.mark.integration

TEST_DB = "threatactors_cisa"
KEV_FIXTURE = Path(__file__).parent / "fixtures" / "kev_sample.json"
ADV_FIXTURE = Path(__file__).parent / "fixtures" / "advisories_sample.xml"


@pytest.fixture(scope="module")
def cisa_db() -> Iterator[str]:
    yield from fresh_database(TEST_DB)


async def _with_engine(db: str, fn):  # type: ignore[no-untyped-def]
    engine = create_async_engine(dsn(db))
    try:
        return await fn(engine)
    finally:
        await engine.dispose()


def _transport(payload: bytes) -> httpx.MockTransport:
    return httpx.MockTransport(lambda request: httpx.Response(200, content=payload))


async def _rows(db: str, sql: str):  # type: ignore[no-untyped-def]
    conn = await asyncpg.connect(**pg_params(db))  # type: ignore[arg-type]
    try:
        return list(await conn.fetch(sql))
    finally:
        await conn.close()


# --------------------------------------------------------------------------- KEV parse (pure)


def test_parse_kev_skips_entries_without_cve() -> None:
    bundle = json.loads(KEV_FIXTURE.read_text())
    records, skipped = parse_kev_bundle(bundle)
    assert [r.cve_id for r in records] == ["CVE-2017-0144", "CVE-2021-26855"]
    assert skipped == 1
    assert records[0].ransomware is True  # knownRansomwareCampaignUse == Known
    assert records[1].ransomware is False


def test_parse_kev_rejects_garbage_top_level() -> None:
    with pytest.raises(ConnectorDataError):
        parse_kev_bundle({"not": "a kev bundle"})


# --------------------------------------------------------------------------- KEV catalog (DB)


async def test_kev_ingest_and_idempotent_rerun(cisa_db: str) -> None:
    payload = KEV_FIXTURE.read_bytes()

    async def run(engine):  # type: ignore[no-untyped-def]
        conn = CisaKevConnector(engine, transport=_transport(payload))
        return await run_connector(engine, conn)

    n = await _with_engine(cisa_db, run)
    assert n == 2  # the entry without a cveID was skipped

    rows = await _rows(
        cisa_db,
        "SELECT cve_id, ransomware, date_added IS NOT NULL AS has_date,"
        " source_name FROM known_vulnerability ORDER BY cve_id",
    )
    assert [r["cve_id"] for r in rows] == ["CVE-2017-0144", "CVE-2021-26855"]
    assert rows[0]["ransomware"] is True
    assert rows[0]["has_date"] and rows[0]["source_name"] == "cisa-kev"

    # Re-run: zero duplicates.
    await _with_engine(cisa_db, run)
    again = await _rows(cisa_db, "SELECT count(*) AS n FROM known_vulnerability")
    assert int(again[0]["n"]) == 2


async def test_kev_partial_on_skipped_entries(cisa_db: str) -> None:
    async def run(engine):  # type: ignore[no-untyped-def]
        conn = CisaKevConnector(engine, transport=_transport(KEV_FIXTURE.read_bytes()))
        await run_connector(engine, conn)

    await _with_engine(cisa_db, run)
    rows = await _rows(
        cisa_db,
        "SELECT status FROM collection_run WHERE connector = 'cisa-kev'"
        " ORDER BY started_at DESC LIMIT 1",
    )
    assert rows[0]["status"] == "partial"


async def test_kev_garbage_fails_run_with_summary(cisa_db: str) -> None:
    async def run(engine):  # type: ignore[no-untyped-def]
        conn = CisaKevConnector(engine, transport=_transport(b"{not json"))
        await run_connector(engine, conn)

    with pytest.raises(ConnectorDataError):
        await _with_engine(cisa_db, run)

    rows = await _rows(
        cisa_db,
        "SELECT status, error_summary FROM collection_run"
        " WHERE connector = 'cisa-kev' ORDER BY started_at DESC LIMIT 1",
    )
    assert rows[0]["status"] == "failed"
    assert (rows[0]["error_summary"] or "") != ""


# --------------------------------------------------------------------------- advisories


async def test_advisories_ingest_and_idempotent_rerun(cisa_db: str) -> None:
    payload = ADV_FIXTURE.read_bytes()

    async def run(engine):  # type: ignore[no-untyped-def]
        conn = CisaAdvisoriesConnector(engine, transport=_transport(payload))
        return await run_connector(engine, conn)

    n = await _with_engine(cisa_db, run)
    assert n == 2
    rows = await _rows(
        cisa_db, "SELECT advisory_id, title FROM advisory ORDER BY advisory_id"
    )
    assert [r["advisory_id"] for r in rows] == ["aa24-123a", "aa24-200b"]

    await _with_engine(cisa_db, run)
    again = await _rows(cisa_db, "SELECT count(*) AS n FROM advisory")
    assert int(again[0]["n"]) == 2


async def test_advisories_garbage_fails_run(cisa_db: str) -> None:
    async def run(engine):  # type: ignore[no-untyped-def]
        conn = CisaAdvisoriesConnector(engine, transport=_transport(b"<rss>unclosed"))
        await run_connector(engine, conn)

    with pytest.raises(ConnectorDataError):
        await _with_engine(cisa_db, run)
    rows = await _rows(
        cisa_db,
        "SELECT status FROM collection_run WHERE connector = 'cisa-advisories'"
        " ORDER BY started_at DESC LIMIT 1",
    )
    assert rows[0]["status"] == "failed"


# --------------------------------------------------------------------------- live smoke


async def test_kev_live_smoke(cisa_db: str, live_dns: None) -> None:
    skip_without_dns("www.cisa.gov")
    async def run(engine):  # type: ignore[no-untyped-def]
        return await run_connector(engine, CisaKevConnector(engine))

    n = await skip_on_unavailable(_with_engine)(cisa_db, run)
    assert n > 500  # real KEV catalog is 1200+ entries
    rows = await _rows(
        cisa_db, "SELECT ransomware FROM known_vulnerability WHERE cve_id = 'CVE-2017-0144'"
    )
    assert len(rows) == 1 and rows[0]["ransomware"] is True
