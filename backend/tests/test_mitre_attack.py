"""P3-02 MITRE ATT&CK STIX connector — pinned v20.

Parse/normalisation runs against a recorded fixture (unit tier); catalog upserts, idempotency
and provenance run against real Postgres; one live smoke proves the pinned release URL still
delivers the bundle. Red-first.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path

import asyncpg
import httpx
import pytest
from app.connectors.mitre_attack import (
    ATTACK_ENTERPRISE_URL,
    MitreAttackConnector,
    parse_attack_bundle,
)
from db_utils import dsn, fresh_database, pg_params
from sqlalchemy.ext.asyncio import create_async_engine

FIXTURE = Path(__file__).parent / "fixtures" / "attack_bundle_sample.json"

pytestmark = pytest.mark.integration  # module has DB + live tiers; pure-parse tests opt out below


def _bundle() -> dict:  # type: ignore[type-arg]
    return json.loads(FIXTURE.read_text())


# --------------------------------------------------------------------------- parse (pure)


def test_parse_techniques_software_and_deprecation() -> None:
    techs, softs = parse_attack_bundle(_bundle())
    by_id = {t.technique_id: t for t in techs}
    assert set(by_id) == {"T1566", "T1566.001", "T9999"}  # sub-techniques kept as their own rows
    assert by_id["T1566"].name == "Phishing"
    assert "initial-access" in by_id["T1566"].tactics
    assert by_id["T9999"].deprecated is True
    assert by_id["T1566.001"].version == "2.1"

    s_by_id = {s.software_id: s for s in softs}
    assert set(s_by_id) == {"S0002", "S0005"}
    assert s_by_id["S0002"].stix_type == "malware"
    assert s_by_id["S0005"].stix_type == "tool"


def test_parse_skips_objects_without_mitre_external_id() -> None:
    bundle = _bundle()
    bundle["objects"] = [o for o in bundle["objects"] if o["type"] != "attack-pattern"]
    techs, softs = parse_attack_bundle(bundle)
    assert techs == []
    assert len(softs) == 2


# --------------------------------------------------------------------------- catalog (DB)

TEST_DB = "threatactors_mitre"


@pytest.fixture(scope="module")
def mitre_db() -> Iterator[str]:
    yield from fresh_database(TEST_DB)


def _engine(db: str):  # type: ignore[no-untyped-def]
    return create_async_engine(dsn(db))


async def _count(db: str, table: str) -> int:
    conn = await asyncpg.connect(**pg_params(db))  # type: ignore[arg-type]
    try:
        return int(await conn.fetchval(f"SELECT count(*) FROM {table}"))
    finally:
        await conn.close()


def _connector(mitre_db: str, payload: bytes) -> MitreAttackConnector:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=payload)

    return MitreAttackConnector(_engine(mitre_db), transport=httpx.MockTransport(handler))


async def test_collect_populates_catalog_with_provenance(mitre_db: str) -> None:
    conn = _connector(mitre_db, FIXTURE.read_bytes())
    n = await conn.collect()
    assert n == 5  # 3 techniques + 2 software

    db = await asyncpg.connect(**pg_params(mitre_db))  # type: ignore[arg-type]
    try:
        row = await db.fetchrow(
            "SELECT name, stix_version, deprecated, tactics, source_name,"
            " collected_at IS NOT NULL AS has_prov"
            " FROM attack_technique WHERE technique_id = 'T1566'"
        )
    finally:
        await db.close()
    assert row["name"] == "Phishing"
    assert row["stix_version"] == "2.0"
    assert not row["deprecated"]
    assert "initial-access" in row["tactics"]
    assert row["source_name"] == "mitre-attack"
    assert row["has_prov"]


async def test_reingest_is_idempotent_and_updates_only_changed_versions(mitre_db: str) -> None:
    await _connector(mitre_db, FIXTURE.read_bytes()).collect()
    before_t = await _count(mitre_db, "attack_technique")
    before_s = await _count(mitre_db, "attack_software")

    # Second identical ingest: zero duplicates.
    await _connector(mitre_db, FIXTURE.read_bytes()).collect()
    assert await _count(mitre_db, "attack_technique") == before_t
    assert await _count(mitre_db, "attack_software") == before_s

    # Changed version propagates — still no duplicates.
    bumped = _bundle()
    for obj in bumped["objects"]:
        if obj.get("external_references", [{}])[0].get("external_id") == "T1566":
            obj["x_mitre_version"] = "9.9"
    await _connector(mitre_db, json.dumps(bumped).encode()).collect()

    assert await _count(mitre_db, "attack_technique") == before_t
    db = await asyncpg.connect(**pg_params(mitre_db))  # type: ignore[arg-type]
    try:
        v = await db.fetchval(
            "SELECT stix_version FROM attack_technique WHERE technique_id = 'T1566'"
        )
    finally:
        await db.close()
    assert v == "9.9"


# --------------------------------------------------------------------------- live smoke


async def test_live_smoke_pinned_v20_bundle(mitre_db: str) -> None:
    """Proves the pinned release URL still serves a real bundle (acceptance criterion 3)."""
    conn = MitreAttackConnector(_engine(mitre_db))  # real transport, no mock
    assert ATTACK_ENTERPRISE_URL.startswith("https://")
    n = await conn.collect()
    assert n > 600  # full enterprise catalog is ~1k+ objects

    db = await asyncpg.connect(**pg_params(mitre_db))  # type: ignore[arg-type]
    try:
        t1566 = await db.fetchval(
            "SELECT count(*) FROM attack_technique WHERE technique_id = 'T1566'"
        )
    finally:
        await db.close()
    assert t1566 == 1
