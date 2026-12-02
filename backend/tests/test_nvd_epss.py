"""P3-04 NVD + EPSS enrichment connectors (integration tier).

Pagination is proven with multi-page fixtures; rate-limit backoff by making the first upstream
call fail 503. Per-field source lineage is the core acceptance property: an EPSS-only run must
leave CVSS fields NULL, and a later NVD run must not clobber EPSS values (and vice versa).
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

from app.connectors.epss import EpssConnector, parse_epss_page
from app.connectors.errors import ConnectorDataError
from app.connectors.nvd import NvdConnector, parse_nvd_page

pytestmark = pytest.mark.integration

TEST_DB = "threatactors_enrich"
FIX = Path(__file__).parent / "fixtures"


@pytest.fixture(scope="module")
def enrich_db() -> Iterator[str]:
    yield from fresh_database(TEST_DB)


async def _with_engine(db: str, fn):  # type: ignore[no-untyped-def]
    engine = create_async_engine(dsn(db))
    try:
        return await fn(engine)
    finally:
        await engine.dispose()


async def _rows(db: str, sql: str):  # type: ignore[no-untyped-def]
    conn = await asyncpg.connect(**pg_params(db))  # type: ignore[arg-type]
    try:
        return list(await conn.fetch(sql))
    finally:
        await conn.close()


# --------------------------------------------------------------------------- parse (pure)


def test_parse_nvd_page_prefers_v31_and_skips_unscored() -> None:
    page = json.loads((FIX / "nvd_page.json").read_text())
    recs, total = parse_nvd_page(page)
    assert total == 2
    assert len(recs) == 1
    r = recs[0]
    assert r.cve_id == "CVE-2017-0144"
    assert r.cvss_vector.startswith("CVSS:3.1/")
    assert r.cvss_score == pytest.approx(8.1)


def test_parse_nvd_page_rejects_garbage() -> None:
    with pytest.raises(ConnectorDataError):
        parse_nvd_page({"nothing": "here"})


def test_parse_epss_page() -> None:
    page = json.loads((FIX / "epss_page.json").read_text())
    recs, total = parse_epss_page(page)
    assert total == 3 and len(recs) == 2
    assert recs[0].cve_id == "CVE-2017-0144"
    assert recs[0].epss == pytest.approx(0.97586)
    assert recs[0].percentile == pytest.approx(0.99983)


def test_parse_epss_page_rejects_garbage() -> None:
    with pytest.raises(ConnectorDataError):
        parse_epss_page({"data": "not-a-list"})


# ------------------------------------------------------------- pagination + backoff (DB)


def _nvd_transport(flaky: bool = False) -> tuple[httpx.MockTransport, list[int]]:
    calls: list[int] = []

    def handler(request: httpx.Request) -> httpx.Response:
        start = int(request.url.params.get("startIndex", "0"))
        calls.append(start)
        if flaky and len(calls) == 1:
            return httpx.Response(503)
        name = "nvd_page.json" if start == 0 else "nvd_page1.json"
        return httpx.Response(200, content=(FIX / name).read_bytes())

    return httpx.MockTransport(handler), calls


async def test_nvd_paginates_until_total(enrich_db: str) -> None:
    transport, calls = _nvd_transport()

    async def run(engine):  # type: ignore[no-untyped-def]
        conn = NvdConnector(engine, transport=transport)
        return await conn.collect()

    n = await _with_engine(enrich_db, run)
    assert n == 2
    assert calls == [0, 1]  # paged exactly to totalResults, no extra request
    rows = await _rows(
        enrich_db,
        "SELECT cve_id, cvss_score, cvss_source FROM cve_enrichment ORDER BY cve_id",
    )
    assert [r["cve_id"] for r in rows] == ["CVE-2017-0144", "CVE-2021-26855"]
    assert all(r["cvss_source"] == "nvd" for r in rows)


async def test_nvd_backs_off_on_503_then_succeeds(enrich_db: str) -> None:
    transport, calls = _nvd_transport(flaky=True)

    async def run(engine):  # type: ignore[no-untyped-def]
        return await NvdConnector(engine, transport=transport).collect()

    n = await _with_engine(enrich_db, run)
    assert n == 2
    assert calls.count(0) == 2  # first attempt got 503 and was retried


# --------------------------------------------------------------------------- per-field lineage (DB)


async def test_epss_only_then_nvd_preserves_each_field_group(enrich_db: str) -> None:
    def epss_handler(request: httpx.Request) -> httpx.Response:
        offset = int(request.url.params.get("offset", "0"))
        name = "epss_page.json" if offset == 0 else "epss_page1.json"
        return httpx.Response(200, content=(FIX / name).read_bytes())

    async def run_epss(engine):  # type: ignore[no-untyped-def]
        conn = EpssConnector(engine, transport=httpx.MockTransport(epss_handler))
        return await conn.collect()

    n = await _with_engine(enrich_db, run_epss)
    assert n == 3

    rows = await _rows(
        enrich_db,
        "SELECT cve_id, epss, epss_source, cvss_score FROM cve_enrichment ORDER BY cve_id",
    )
    assert len(rows) == 3
    assert all(r["epss_source"] == "first-epss" for r in rows)
    # Per-field lineage both ways: a CVE never seen by NVD has NULL cvss, while the two CVEs
    # NVD already scored keep their scores through the EPSS-only upsert.
    new = [r for r in rows if r["cve_id"] == "CVE-2024-21762"][0]
    assert new["cvss_score"] is None
    scored = [r for r in rows if r["cve_id"] == "CVE-2017-0144"][0]
    assert scored["cvss_score"] is not None

    # NVD run must not clobber EPSS fields on overlapping CVEs.
    transport, _ = _nvd_transport()

    async def run_nvd(engine):  # type: ignore[no-untyped-def]
        return await NvdConnector(engine, transport=transport).collect()

    await _with_engine(enrich_db, run_nvd)
    rows2 = await _rows(
        enrich_db,
        "SELECT cve_id, epss, cvss_score FROM cve_enrichment WHERE cve_id = 'CVE-2017-0144'",
    )
    assert rows2[0]["epss"] == pytest.approx(0.97586)  # survived the NVD upsert
    assert rows2[0]["cvss_score"] is not None


async def test_reingest_idempotent(enrich_db: str) -> None:
    before = await _rows(enrich_db, "SELECT count(*) AS n FROM cve_enrichment")
    transport, _ = _nvd_transport()

    async def run(engine):  # type: ignore[no-untyped-def]
        return await NvdConnector(engine, transport=transport).collect()

    await _with_engine(enrich_db, run)
    after = await _rows(enrich_db, "SELECT count(*) AS n FROM cve_enrichment")
    assert int(before[0]["n"]) == int(after[0]["n"])


# ------------------------------------------------------------------- live smoke (EPSS)


async def test_epss_live_smoke_single_record(enrich_db: str, live_dns: None) -> None:
    skip_without_dns("api.first.org")
    async def run(engine):  # type: ignore[no-untyped-def]
        conn = EpssConnector(
            engine,
            url="https://api.first.org/data/v1/epss?limit=1",
            max_pages=1,
        )
        return await conn.collect()

    n = await skip_on_unavailable(_with_engine)(enrich_db, run)
    assert n == 1
