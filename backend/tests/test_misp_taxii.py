"""P3-05 MISP connector + TAXII 2.1 foundation (integration tier for DB writes).

MISP: events → source+evidence rows, TLP preserved from tags, idempotent re-ingest via
external_ref, API key never surfaced in logs or run error summaries.
TAXII: discovery/collection client with STIX 2.1 bundle validation incl. malformed rejection.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Iterator
from pathlib import Path

import asyncpg
import httpx
import pytest
from app.connectors.misp import MispConnector, parse_misp_events
from app.connectors.taxii import TaxiiClient, validate_stix_bundle
from db_utils import dsn, fresh_database, pg_params
from sqlalchemy.ext.asyncio import create_async_engine

from app.connectors.errors import ConnectorDataError
from app.connectors.runner import run_connector

pytestmark = pytest.mark.integration

TEST_DB = "threatactors_misp"
FIX = Path(__file__).parent / "fixtures"
API_KEY = "sup3r-secret-misp-key-DO-NOT-LOG"


@pytest.fixture(scope="module")
def misp_db() -> Iterator[str]:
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


# --------------------------------------------------------------------------- MISP parse (pure)


def test_parse_misp_events_maps_tlp_and_attributes() -> None:
    payload = json.loads((FIX / "misp_events.json").read_text())
    events = parse_misp_events(payload)
    assert len(events) == 2
    first, second = events
    assert first.tlp_marking == "AMBER"  # from tlp:amber tag
    assert second.tlp_marking == "CLEAR"  # unmarked default
    assert first.info.startswith("Emotet")
    assert len(first.attributes) == 2
    assert first.attributes[0].value == "203.0.113.66"


def test_parse_misp_events_rejects_garbage() -> None:
    with pytest.raises(ConnectorDataError):
        parse_misp_events({"nope": True})


# --------------------------------------------------------------------------- MISP ingestion (DB)


def _misp_connector(misp_db: str, payload: bytes | None = None) -> MispConnector:
    content = payload if payload is not None else (FIX / "misp_events.json").read_bytes()

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["Authorization"] == API_KEY  # sent, but never logged
        return httpx.Response(200, content=content)

    return MispConnector(
        create_async_engine(dsn(misp_db)),
        url="https://misp.example.test",
        api_key=API_KEY,
        transport=httpx.MockTransport(handler),
    )


async def test_misp_ingest_creates_source_and_evidence_with_tlp(misp_db: str) -> None:
    async def run(engine):  # type: ignore[no-untyped-def]
        conn = MispConnector(
            engine,
            url="https://misp.example.test",
            api_key=API_KEY,
            transport=httpx.MockTransport(
                lambda r: httpx.Response(200, content=(FIX / "misp_events.json").read_bytes())
            ),
        )
        return await conn.collect()

    n = await _with_engine(misp_db, run)
    assert n == 2

    rows = await _rows(
        misp_db,
        "SELECT external_ref, tlp_marking, summary, observation_time IS NOT NULL AS has_time"
        " FROM evidence ORDER BY external_ref",
    )
    assert len(rows) == 2
    by_uuid = {r["external_ref"]: r for r in rows}
    amber = by_uuid["misp:e1a2b3c4-0000-4000-8000-000000000001"]
    assert amber["tlp_marking"] == "AMBER"
    assert amber["has_time"]
    clear = by_uuid["misp:e1a2b3c4-0000-4000-8000-000000000002"]
    assert clear["tlp_marking"] == "CLEAR"

    srcs = await _rows(
        misp_db, "SELECT publisher, kind FROM source WHERE url = 'https://misp.example.test'"
    )
    assert len(srcs) == 1 and srcs[0]["kind"] == "osint"


async def test_misp_reingest_is_idempotent(misp_db: str) -> None:
    async def run(engine):  # type: ignore[no-untyped-def]
        conn = MispConnector(
            engine,
            url="https://misp.example.test",
            api_key=API_KEY,
            transport=httpx.MockTransport(
                lambda r: httpx.Response(200, content=(FIX / "misp_events.json").read_bytes())
            ),
        )
        return await conn.collect()

    await _with_engine(misp_db, run)
    rows = await _rows(
        misp_db,
        "SELECT count(*) AS e FROM evidence WHERE external_ref LIKE 'misp:%'",
    )
    srcs = await _rows(
        misp_db, "SELECT count(*) AS s FROM source WHERE url = 'https://misp.example.test'"
    )
    assert int(rows[0]["e"]) == 2 and int(srcs[0]["s"]) == 1


async def test_misp_api_key_never_logged_or_stored(misp_db: str, caplog) -> None:
    caplog.set_level(logging.DEBUG)

    async def run(engine):  # type: ignore[no-untyped-def]
        conn = MispConnector(
            engine,
            url="https://misp.example.test",
            api_key=API_KEY,
            transport=httpx.MockTransport(lambda r: httpx.Response(200, content=b"garbage")),
        )
        return await run_connector(engine, conn)

    with pytest.raises(ConnectorDataError):
        await _with_engine(misp_db, run)

    assert API_KEY not in caplog.text
    summaries = await _rows(
        misp_db, "SELECT error_summary FROM collection_run WHERE connector = 'misp'"
    )
    joined = " ".join(str(r["error_summary"]) for r in summaries)
    assert API_KEY not in joined


# ------------------------------------------------------------------- TAXII foundation

_BUNDLE = {
    "type": "bundle",
    "id": "bundle--11111111-1111-4111-8111-111111111111",
    "spec_version": "2.1",
    "objects": [{"type": "indicator", "spec_version": "2.1", "id": "indicator--aaaa"}],
}


def test_validate_stix_bundle_accepts_valid_21() -> None:
    objs = validate_stix_bundle(_BUNDLE)
    assert len(objs) == 1 and objs[0]["type"] == "indicator"


@pytest.mark.parametrize(
    "bad",
    [
        {"type": "not-a-bundle"},
        {**_BUNDLE, "spec_version": "2.0"},
        {**_BUNDLE, "objects": "nope"},
        json.loads("null"),
    ],
)
def test_validate_stix_bundle_rejects_malformed(bad: object) -> None:
    with pytest.raises(ConnectorDataError):
        validate_stix_bundle(bad)  # type: ignore[arg-type]


async def test_taxii_discovery_and_collection_fetch() -> None:
    discovery = {
        "title": "Test TAXII",
        "description": "",
        "default": "/taxii/",
        "collections": [{"id": "col1", "title": "Feed"}],
    }

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/taxii/":
            return httpx.Response(200, content=json.dumps(discovery).encode())
        if request.url.path.endswith("/collections/col1/objects"):
            return httpx.Response(200, content=json.dumps(_BUNDLE).encode())
        return httpx.Response(404)

    client = TaxiiClient(
        "https://taxii.example.test/taxii", transport=httpx.MockTransport(handler)
    )
    info = await client.discover()
    assert info["title"] == "Test TAXII" and len(info["collections"]) == 1
    objects = await client.get_collection_objects("col1")
    assert objects[0]["id"] == "indicator--aaaa"


async def test_taxii_discovery_rejects_garbage() -> None:
    client = TaxiiClient(
        "https://taxii.example.test/taxii",
        transport=httpx.MockTransport(lambda r: httpx.Response(200, content=b'{"junk":1}')),
    )
    with pytest.raises(ConnectorDataError):
        await client.discover()
