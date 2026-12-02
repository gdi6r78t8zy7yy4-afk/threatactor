"""P2-02 source/evidence/assessment domain migration contract (integration tier).

Asserts `0004_evidence_assessment`: tables, Admiralty reliability enums, TLP default on
evidence, assessment audit fields + supersession CHECK, protected_scope uniqueness and
lineage FKs per ARCHITECTURE §4. Red-first until the migration exists.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from typing import Any

import asyncpg
import pytest
from db_utils import fresh_database, pg_params

pytestmark = pytest.mark.integration

EA_DB = "threatactors_evidence_test"


@pytest.fixture(scope="module")
def ea_db() -> Iterator[str]:
    yield from fresh_database(EA_DB)


def _sql(db: str, stmt: str, *args: Any) -> list[asyncpg.Record]:
    async def run() -> list[asyncpg.Record]:
        conn = await asyncpg.connect(**pg_params(db))  # type: ignore[arg-type]
        try:
            return list(await conn.fetch(stmt, *args))
        finally:
            await conn.close()

    return asyncio.run(run())


def _exec(db: str, stmt: str, *args: Any) -> None:
    async def run() -> None:
        conn = await asyncpg.connect(**pg_params(db))  # type: ignore[arg-type]
        try:
            await conn.execute(stmt, *args)
        finally:
            await conn.close()

    asyncio.run(run())


def _one(db: str, stmt: str, *args: Any) -> Any:
    return _sql(db, stmt, *args)[0][0]


EA_TABLES = {"source", "evidence", "assessment", "assessment_evidence", "protected_scope"}


def test_all_tables_exist(ea_db: str) -> None:
    rows = _sql(ea_db, "SELECT tablename FROM pg_tables WHERE schemaname='public'")
    names = {r["tablename"] for r in rows}
    missing = EA_TABLES - names
    assert not missing, f"missing tables: {sorted(missing)}"


def test_source_kind_enum_rejected(ea_db: str) -> None:
    with pytest.raises(asyncpg.InvalidTextRepresentationError):
        _exec(
            ea_db,
            "INSERT INTO source (publisher, kind) VALUES ($1, $2)",
            "Test Publisher",
            "whisper-network",  # not in source_kind vocabulary
        )


def test_admiralty_reliability_enum_enforced(ea_db: str) -> None:
    with pytest.raises(asyncpg.InvalidTextRepresentationError):
        _exec(
            ea_db,
            "INSERT INTO source (publisher, kind, reliability) VALUES ($1, $2, $3)",
            "Vendor X",
            "vendor",
            "H",  # Admiralty scale is A–F only
        )


def test_admiralty_credibility_enum_enforced(ea_db: str) -> None:
    with pytest.raises(asyncpg.InvalidTextRepresentationError):
        _exec(
            ea_db,
            "INSERT INTO source (publisher, kind, credibility) VALUES ($1, $2, $3)",
            "Vendor Y",
            "vendor",
            "9",  # credibility scale is 1–6 only
        )


def test_source_lineage_self_fk(ea_db: str) -> None:
    up = _one(
        ea_db,
        "INSERT INTO source (publisher, kind, reliability, credibility) "
        "VALUES ($1, 'government', 'B', '2') RETURNING id",
        "CISA",
    )
    rep = _one(
        ea_db,
        "INSERT INTO source (publisher, kind, upstream_source_id) "
        "VALUES ($1, 'osint', $2) RETURNING upstream_source_id",
        "News Republish",
        up,
    )
    assert str(rep) == str(up)
    with pytest.raises(asyncpg.ForeignKeyViolationError):
        _exec(
            ea_db,
            "INSERT INTO source (publisher, kind, upstream_source_id) VALUES ($1, 'osint', $2)",
            "Orphan",
            "00000000-0000-0000-0000-000000000000",
        )


def test_evidence_requires_source_and_defaults_clear(ea_db: str) -> None:
    with pytest.raises(asyncpg.NotNullViolationError):
        _exec(ea_db, "INSERT INTO evidence (summary) VALUES ($1)", "no source")
    src = _one(
        ea_db,
        "INSERT INTO source (publisher, kind) VALUES ('Pub', 'osint') RETURNING id",
    )
    tlp = _one(
        ea_db,
        "INSERT INTO evidence (summary, source_id) VALUES ($1, $2) RETURNING tlp_marking",
        "TLP default check",
        src,
    )
    assert tlp == "CLEAR"


def test_evidence_reliability_and_observation_time(ea_db: str) -> None:
    src = _one(
        ea_db,
        "INSERT INTO source (publisher, kind) VALUES ('Pub2', 'internal') RETURNING id",
    )
    row = _sql(
        ea_db,
        "INSERT INTO evidence (summary, source_id, reliability, observation_time) "
        "VALUES ($1, $2, 'A', '2026-01-01T00:00:00Z') RETURNING reliability, observation_time",
        "event time test",
        src,
    )[0]
    assert row["reliability"] == "A"
    assert row["observation_time"].year == 2026


def test_evidence_reliability_enum_rejected(ea_db: str) -> None:
    src = _one(
        ea_db,
        "INSERT INTO source (publisher, kind) VALUES ('Pub3', 'osint') RETURNING id",
    )
    with pytest.raises(asyncpg.InvalidTextRepresentationError):
        _exec(
            ea_db,
            "INSERT INTO evidence (summary, source_id, reliability) VALUES ($1, $2, $3)",
            "bad reliability",
            src,
            "Z9",
        )


def _actor(ea_db: str, name: str) -> Any:
    return _one(ea_db, "INSERT INTO threat_actor (name) VALUES ($1) RETURNING id", name)


def _user(ea_db: str, email: str) -> Any:
    return _one(
        ea_db,
        "INSERT INTO users (email, password_hash, role, clearance_tlp) "
        "VALUES ($1, 'x', 'analyst', 'CLEAR') RETURNING id",
        email,
    )


def _evidence(ea_db: str) -> Any:
    src = _one(
        ea_db,
        "INSERT INTO source (publisher, kind) VALUES ('AssessPub', 'osint') RETURNING id",
    )
    return _one(
        ea_db,
        "INSERT INTO evidence (summary, source_id) VALUES ('assess ev', $1) RETURNING id",
        src,
    )


def test_assessment_audit_fields_required(ea_db: str) -> None:
    aid = _actor(ea_db, "Assessed Actor")
    missing_field_cases = [
        # each omits exactly one mandatory audit field
        "INSERT INTO assessment (actor_id, weights_version, rationale, confidence)"
        " VALUES ($1, 1, 'r', 'probable')",
        "INSERT INTO assessment (actor_id, weights_version, statement, confidence)"
        " VALUES ($1, 1, 's', 'probable')",
        "INSERT INTO assessment (actor_id, weights_version, statement, rationale)"
        " VALUES ($1, 1, 's', 'r')",
    ]
    for stmt in missing_field_cases:
        with pytest.raises(asyncpg.NotNullViolationError):
            _exec(ea_db, stmt, aid)


def test_assessment_ic_confidence_enum_enforced(ea_db: str) -> None:
    aid = _actor(ea_db, "Enum Actor")
    with pytest.raises(asyncpg.InvalidTextRepresentationError):
        _exec(
            ea_db,
            "INSERT INTO assessment (actor_id, weights_version, statement, rationale, confidence) "
            "VALUES ($1, 1, 's', 'r', $2)",
            aid,
            "pretty_sure",  # not on the IC scale
        )


def test_assessor_type_enum_and_null_author_for_rule(ea_db: str) -> None:
    aid = _actor(ea_db, "Rule Actor")
    author = _user(ea_db, "assessor@example.invalid")
    human = _sql(
        ea_db,
        "INSERT INTO assessment (actor_id, weights_version, statement, rationale, confidence, "
        "assessor_type, author_id) VALUES ($1, 1, 's', 'r', 'probable', 'human', $2) "
        "RETURNING assessor_type",
        aid,
        author,
    )[0]["assessor_type"]
    assert human == "human"
    # rule-derived assessments carry no author — NULL must be allowed
    rule_author = _one(
        ea_db,
        "INSERT INTO assessment (actor_id, weights_version, statement, rationale,"
        " confidence, assessor_type) VALUES ($1, 1, 's', 'r', 'probable', 'rule')"
        " RETURNING author_id",
        aid,
    )
    assert rule_author is None
    with pytest.raises(asyncpg.InvalidTextRepresentationError):
        _exec(
            ea_db,
            "INSERT INTO assessment (actor_id, weights_version, statement, rationale,"
            " confidence, assessor_type) VALUES ($1, 1, 's', 'r', 'probable', $2)",
            aid,
            "oracle",  # not human|rule
        )


def test_assessment_author_fk_enforced(ea_db: str) -> None:
    aid = _actor(ea_db, "FK Actor")
    with pytest.raises(asyncpg.ForeignKeyViolationError):
        _exec(
            ea_db,
            "INSERT INTO assessment (actor_id, weights_version, statement, rationale,"
            " confidence, author_id) VALUES ($1, 1, 's', 'r', 'probable', $2)",
            aid,
            "00000000-0000-0000-0000-000000000000",
        )


def test_supersede_requires_override_reason(ea_db: str) -> None:
    aid = _actor(ea_db, "Lineage Actor")
    first = _one(
        ea_db,
        "INSERT INTO assessment (actor_id, weights_version, statement, rationale, confidence) "
        "VALUES ($1, 1, 'v1', 'r1', 'probable') RETURNING id",
        aid,
    )
    # empty / whitespace override_reason must violate the CHECK
    for reason in ("", "   "):
        with pytest.raises(asyncpg.CheckViolationError):
            _exec(
                ea_db,
                "INSERT INTO assessment (actor_id, weights_version, statement, rationale,"
                " confidence, supersedes_id, override_reason)"
                " VALUES ($1, 1, 'v2', 'r2', 'highly_likely', $2, $3)",
                aid,
                first,
                reason,
            )
    second = _one(
        ea_db,
        "INSERT INTO assessment (actor_id, weights_version, statement, rationale, confidence, "
        "supersedes_id, override_reason) VALUES ($1, 1, 'v2', 'r2', 'highly_likely', $2, $3) "
        "RETURNING id",
        aid,
        first,
        "new source corroborates higher confidence",
    )
    assert str(second) != str(first)


def test_assessment_evidence_link_and_fk_enforcement(ea_db: str) -> None:
    aid = _actor(ea_db, "Evidence Linked Actor")
    ass = _one(
        ea_db,
        "INSERT INTO assessment (actor_id, weights_version, statement, rationale, confidence) "
        "VALUES ($1, 1, 's', 'r', 'probable') RETURNING id",
        aid,
    )
    ev = _evidence(ea_db)
    _exec(
        ea_db,
        "INSERT INTO assessment_evidence (assessment_id, evidence_id) VALUES ($1, $2)",
        ass,
        ev,
    )
    # duplicate link violates the composite PK
    with pytest.raises(asyncpg.UniqueViolationError):
        _exec(
            ea_db,
            "INSERT INTO assessment_evidence (assessment_id, evidence_id) VALUES ($1, $2)",
            ass,
            ev,
        )
    with pytest.raises(asyncpg.ForeignKeyViolationError):
        _exec(
            ea_db,
            "INSERT INTO assessment_evidence (assessment_id, evidence_id) VALUES ($1, $2)",
            ass,
            "00000000-0000-0000-0000-000000000000",
        )


def test_protected_scope_unique_per_kind_value(ea_db: str) -> None:
    _exec(
        ea_db,
        "INSERT INTO protected_scope (kind, value) VALUES ('sector', 'energy')",
    )
    with pytest.raises(asyncpg.UniqueViolationError):
        _exec(
            ea_db,
            "INSERT INTO protected_scope (kind, value) VALUES ('sector', 'energy')",
        )
    # same value under a different kind is fine
    _exec(
        ea_db,
        "INSERT INTO protected_scope (kind, value) VALUES ('country', 'energy')",
    )


def test_protected_scope_kind_enum_rejected(ea_db: str) -> None:
    with pytest.raises(asyncpg.InvalidTextRepresentationError):
        _exec(
            ea_db,
            "INSERT INTO protected_scope (kind, value) VALUES ($1, $2)",
            "vibes",
            "everything",
        )
