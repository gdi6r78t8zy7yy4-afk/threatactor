"""P4-01/P4-02 service-tier tests (unit tier, direct calls, no HTTP).

Per KI-015, HTTP-driven async tests under-report coverage of post-await lines; the real
decision logic here (error branches, snapshot semantics, link lifecycle) is exercised by
calling the services directly against a seeded database.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

import asyncpg
import pytest
from db_utils import dsn, fresh_database, pg_params, seed_users
from sqlalchemy.ext.asyncio import create_async_engine

from app.core.errors import (
    ConflictError,
    NotFoundError,
    PermissionDeniedError,
    ValidationError,
)
from app.services import (
    analytics_service,
    attribution_service,
    campaign_service,
    correlation_service,
    dashboard_service,
    diamond_service,
    graph_service,
    relationship_service,
    report_service,
    scoring_service,
    technique_service,
)

pytestmark = pytest.mark.integration

TEST_DB = "threatactors_analytical_svc"

ADMIN_EMAIL = "analytical-svc-admin@acme.example"


@pytest.fixture(scope="module")
def svc_db() -> Iterator[str]:
    def seed(db: str) -> None:
        seed_users(db, [(ADMIN_EMAIL, "AnalyticalSvc-Admin-Pw1!", "admin", "GREEN")])

    yield from fresh_database(TEST_DB, seed=seed)


async def _sql(db: str, stmt: str, *args: Any) -> list[asyncpg.Record]:  # noqa: ANN401
    conn = await asyncpg.connect(**pg_params(db))  # type: ignore[arg-type]
    try:
        return list(await conn.fetch(stmt, *args))
    finally:
        await conn.close()


async def _with_engine(db: str, fn: Any) -> Any:  # noqa: ANN401
    engine = create_async_engine(dsn(db))
    try:
        return await fn(engine)
    finally:
        await engine.dispose()


def _admin_id(rows: list[asyncpg.Record]) -> UUID:
    return [r["id"] for r in rows if r["email"] == ADMIN_EMAIL][0]  # pgproto.UUID ⊂ uuid.UUID


# --------------------------------------------------------------------------- campaigns


async def test_campaign_service_lifecycle(svc_db: str) -> None:
    admin = _admin_id(await _sql(svc_db, "SELECT id, email FROM users"))

    async def run(engine: Any) -> None:  # noqa: ANN401
        camp = await campaign_service.create(engine, "Svc Nightfall", "desc", admin)
        cid = UUID(str(camp["id"]))
        assert camp["is_active"] is True and camp["created_by"] == admin

        with pytest.raises(ConflictError):  # case-insensitive name collision
            await campaign_service.create(engine, "svc NIGHTFALL", None, admin)

        actor_rows = await _sql(
            svc_db, "INSERT INTO threat_actor (name) VALUES ('Svc Link A') RETURNING id"
        )
        aid = UUID(str(actor_rows[0]["id"]))

        link = await campaign_service.link_actor(engine, cid, aid, "note", admin)
        assert link["note"] == "note" and link["added_by"] == admin
        with pytest.raises(ConflictError):
            await campaign_service.link_actor(engine, cid, aid, None, admin)

        detail = await campaign_service.get_detail(engine, cid)
        assert [a["id"] for a in detail["actors"]] == [str(aid)] or \
               [UUID(str(a["id"])) for a in detail["actors"]] == [aid]

        page = await campaign_service.list_campaigns(engine)
        assert any(UUID(str(c["id"])) == cid for c in page["items"])

        # Empty PATCH is a no-op returning the current row.
        same = await campaign_service.update(engine, cid)
        assert UUID(str(same["id"])) == cid and same["description"] == "desc"

        upd = await campaign_service.update(engine, cid, None, "new desc", False)
        assert upd["is_active"] is False and upd["description"] == "new desc"

        # Rename into an existing name collides case-insensitively.
        other = await campaign_service.create(engine, "Svc Other Camp", None, admin)
        with pytest.raises(ConflictError):
            await campaign_service.update(engine, UUID(str(other["id"])), name="svc nightfall")

        await campaign_service.unlink_actor(engine, cid, aid)
        assert (await campaign_service.get_detail(engine, cid))["actors"] == []
        with pytest.raises(NotFoundError):
            await campaign_service.unlink_actor(engine, cid, aid)

    await _with_engine(svc_db, run)


async def test_campaign_service_error_branches(svc_db: str) -> None:
    admin = _admin_id(await _sql(svc_db, "SELECT id, email FROM users"))
    missing = UUID(int=7)

    async def run(engine: Any) -> None:  # noqa: ANN401
        with pytest.raises(NotFoundError):
            await campaign_service.get_detail(engine, missing)
        with pytest.raises(NotFoundError):
            await campaign_service.update(engine, missing, name="Ghost Rename")

        camp = await campaign_service.create(engine, "Svc Boundary Camp", None, admin)
        cid = UUID(str(camp["id"]))
        actor_rows = await _sql(
            svc_db, "INSERT INTO threat_actor (name) VALUES ('Svc Link B') RETURNING id"
        )
        aid = UUID(str(actor_rows[0]["id"]))

        with pytest.raises(NotFoundError):  # unknown campaign
            await campaign_service.link_actor(engine, missing, aid, None, admin)
        with pytest.raises(NotFoundError):  # unknown actor
            await campaign_service.link_actor(engine, cid, missing, None, admin)

    await _with_engine(svc_db, run)


# --------------------------------------------------------------------------- techniques


async def test_technique_service_snapshot_stale_and_errors(svc_db: str) -> None:
    admin = _admin_id(await _sql(svc_db, "SELECT id, email FROM users"))

    async def run(engine: Any) -> None:  # noqa: ANN401
        actor_rows = await _sql(
            svc_db, "INSERT INTO threat_actor (name) VALUES ('Svc Tech Actor') RETURNING id"
        )
        aid = UUID(str(actor_rows[0]["id"]))

        src_rows = await _sql(
            svc_db, "INSERT INTO source (publisher, kind) VALUES ('SvcPub','osint') RETURNING id"
        )
        ev_rows = await _sql(
            svc_db,
            "INSERT INTO evidence (summary, source_id) VALUES ('svc ev', $1) RETURNING id",
            str(src_rows[0]["id"]),
        )
        ev = UUID(str(ev_rows[0]["id"]))

        await _sql(svc_db, "INSERT INTO attack_technique (technique_id, name, deprecated,"
                           " source_name, collected_at) VALUES ('T1099','Water Torture',false,"
                           " 'svc-seed', now())")
        await _sql(svc_db, "INSERT INTO attack_technique (technique_id, name, deprecated,"
                           " source_name, collected_at) VALUES ('T1098','Account Manipulation',"
                           " true, 'svc-seed', now())")

        row = await technique_service.create_mapping(
            engine, aid, "T1099", "Defense Evasion", admin, evidence_ids=[ev]
        )
        assert row["technique_name"] == "Water Torture" and row["stale"] is False
        assert row["inference_basis"] == "analyst"

        with pytest.raises(ConflictError):  # duplicate (actor, technique, tactic)
            await technique_service.create_mapping(engine, aid, "T1099", "Defense Evasion", admin)

        stale_row = await technique_service.create_mapping(
            engine, aid, "T1098", "Persistence", admin
        )
        assert stale_row["stale"] is True  # deprecated catalog row ⇒ flagged on read

        page = await technique_service.list_mappings(engine, aid)
        by_tid = {m["technique_id"]: m for m in page["items"]}
        assert set(by_tid) == {"T1099", "T1098"}
        assert by_tid["T1099"]["evidence_ids"] == [str(ev)]
        assert by_tid["T1098"]["stale"] is True

        # Snapshot immutability: catalog rename must not rewrite the stored name.
        await _sql(
            svc_db, "UPDATE attack_technique SET name = 'Renamed' WHERE technique_id='T1099'"
        )
        remapped = await technique_service.list_mappings(engine, aid)
        after = {m["technique_id"]: m for m in remapped["items"]}
        assert after["T1099"]["technique_name"] == "Water Torture"

        await technique_service.delete_mapping(engine, aid, UUID(str(row["id"])))
        remaining = await technique_service.list_mappings(engine, aid)
        assert [m["technique_id"] for m in remaining["items"]] == ["T1098"]
        with pytest.raises(NotFoundError):
            await technique_service.delete_mapping(engine, aid, UUID(str(row["id"])))

    await _with_engine(svc_db, run)


async def test_technique_service_not_found_branches(svc_db: str) -> None:
    admin = _admin_id(await _sql(svc_db, "SELECT id, email FROM users"))
    missing = UUID(int=11)

    async def run(engine: Any) -> None:  # noqa: ANN401
        with pytest.raises(NotFoundError):  # unknown actor
            await technique_service.create_mapping(engine, missing, "T1098", "X", admin)

        actor_rows = await _sql(
            svc_db, "INSERT INTO threat_actor (name) VALUES ('Svc Tech Actor 2') RETURNING id"
        )
        aid = UUID(str(actor_rows[0]["id"]))
        with pytest.raises(NotFoundError):  # unknown technique
            await technique_service.create_mapping(engine, aid, "T9999", "X", admin)

        await _sql(svc_db, "INSERT INTO attack_technique (technique_id, name, source_name,"
                           " collected_at) VALUES ('T1097','Ghost Catalog','svc-seed', now())"
                           " ON CONFLICT DO NOTHING")
        with pytest.raises(NotFoundError):  # unknown evidence
            await technique_service.create_mapping(engine, aid, "T1097", "X", admin,
                                                   evidence_ids=[missing])

    await _with_engine(svc_db, run)


# --------------------------------------------------------------------------- relationships


async def test_relationship_service_validation_branches(svc_db: str) -> None:
    admin = _admin_id(await _sql(svc_db, "SELECT id, email FROM users"))

    actor_rows = await _sql(
        svc_db, "INSERT INTO threat_actor (name) VALUES ('Rel Svc A') RETURNING id"
    )
    a = UUID(str(actor_rows[0]["id"]))
    actor_rows2 = await _sql(
        svc_db, "INSERT INTO threat_actor (name) VALUES ('Rel Svc B') RETURNING id"
    )
    b = UUID(str(actor_rows2[0]["id"]))

    async def run(engine: Any) -> None:  # noqa: ANN401
        with pytest.raises(NotFoundError):  # unknown edge type
            await relationship_service.create(
                engine, src_type="threat_actor", src_id=a, dst_type="threat_actor",
                dst_id=b, edge_slug="ghost-type", confidence="suspected", user_id=admin,
            )

        with pytest.raises(ValidationError):  # entity type not resolvable yet
            await relationship_service.create(
                engine, src_type="infrastructure", src_id=a, dst_type="threat_actor",
                dst_id=b, edge_slug="shares-infrastructure", confidence="suspected",
                user_id=admin,
            )

        with pytest.raises(NotFoundError):  # unknown endpoint entity
            await relationship_service.create(
                engine, src_type="threat_actor", src_id=UUID(int=21), dst_type="threat_actor",
                dst_id=b, edge_slug="shares-infrastructure", confidence="suspected",
                user_id=admin,
            )

        with pytest.raises(ValidationError):  # claim cap: asserting_party ⇒ suspected only
            await relationship_service.create(
                engine, src_type="threat_actor", src_id=a, dst_type="threat_actor",
                dst_id=b, edge_slug="shares-infrastructure", confidence="assessed",
                user_id=admin, asserting_party="VendorX report",
            )

        with pytest.raises(NotFoundError):  # unknown evidence id
            await relationship_service.create(
                engine, src_type="threat_actor", src_id=a, dst_type="threat_actor",
                dst_id=b, edge_slug="shares-infrastructure", confidence="confirmed",
                user_id=admin, evidence_ids=[UUID(int=22)],
            )

        created = await relationship_service.create(
            engine, src_type="threat_actor", src_id=a, dst_type="threat_actor",
            dst_id=b, edge_slug="shares-infrastructure", confidence="assessed",
            user_id=admin, rationale="shared ASN + cert overlap",
        )
        rid = UUID(str(created["id"]))

        page = await relationship_service.list_relationships(
            engine, src_type="threat_actor", src_id=a, edge_slug="shares-infrastructure"
        )
        assert any(UUID(str(r["id"])) == rid for r in page["items"])

        reviewed = await relationship_service.review(engine, rid, "accept", admin)
        assert reviewed["review_state"] == "accepted"

        with pytest.raises(NotFoundError):  # review unknown edge
            await relationship_service.review(engine, UUID(int=23), "reject", admin)
        with pytest.raises(NotFoundError):  # get unknown edge via list→get_one path
            from app.services.relationship_service import get_one

            await get_one(engine, UUID(int=24))

    await _with_engine(svc_db, run)


async def test_relationship_service_claim_and_list_filters(svc_db: str) -> None:
    admin = _admin_id(await _sql(svc_db, "SELECT id, email FROM users"))
    actor_rows = await _sql(
        svc_db, "INSERT INTO threat_actor (name) VALUES ('Rel Svc C') RETURNING id"
    )
    a = UUID(str(actor_rows[0]["id"]))
    actor_rows2 = await _sql(
        svc_db, "INSERT INTO threat_actor (name) VALUES ('Rel Svc D') RETURNING id"
    )
    b = UUID(str(actor_rows2[0]["id"]))

    async def run(engine: Any) -> None:  # noqa: ANN401
        claim = await relationship_service.create(
            engine, src_type="threat_actor", src_id=a, dst_type="threat_actor",
            dst_id=b, edge_slug="attributed-to-claim", confidence="suspected",
            user_id=admin, asserting_party="MISP community",
        )
        assert claim["asserting_party"] == "MISP community"

        filtered = await relationship_service.list_relationships(
            engine, edge_slug="attributed-to-claim", review_state_filter="pending",
            confidence_filter="suspected", dst_id=b,
        )
        assert any(UUID(str(r["id"])) == UUID(str(claim["id"])) for r in filtered["items"])

        none = await relationship_service.list_relationships(
            engine, edge_slug="attributed-to-claim", review_state_filter="accepted"
        )
        assert all(UUID(str(r["id"])) != UUID(str(claim["id"])) for r in none["items"])

    await _with_engine(svc_db, run)


# --------------------------------------------------------------------------- correlation


async def test_correlation_scan_idempotency_and_suppression(svc_db: str) -> None:
    admin = _admin_id(await _sql(svc_db, "SELECT id, email FROM users"))

    async def run(engine: Any) -> None:  # noqa: ANN401
        camp_rows = await _sql(
            svc_db, "INSERT INTO campaign (name) VALUES ('Corr Svc Camp') RETURNING id"
        )
        cid = str(camp_rows[0]["id"])
        actor_ids: list[str] = []
        for name in ("Corr Svc A", "Corr Svc B"):
            rows = await _sql(
                svc_db, "INSERT INTO threat_actor (name) VALUES ($1) RETURNING id", name
            )
            aid = str(rows[0]["id"])
            actor_ids.append(aid)
            await _sql(
                svc_db, "INSERT INTO actor_campaign (campaign_id, actor_id) VALUES ($1,$2)",
                cid, aid,
            )

        first = await correlation_service.scan(engine)
        assert first["created"] >= 2
        ids = {r["id"] for r in first["rules"]}
        assert "same-campaign" in ids

        second = await correlation_service.scan(engine)
        assert second["created"] == 0
        assert second["skipped_existing"] >= 2

        # Suppress one minted edge via the relationship service, then rescan.
        page = await relationship_service.list_relationships(
            engine, dst_type="campaign", created_by_prefix="rule:"
        )
        mine = [r for r in page["items"] if str(r["dst_id"]) == cid]
        assert len(mine) == 2
        rid = UUID(str(mine[0]["id"]))
        await relationship_service.review(engine, rid, "suppress", admin)

        third = await correlation_service.scan(engine)
        assert third["created"] == 0
        assert third["skipped_suppressed"] >= 1

        # rule_evidence is stored and readable through the service read path.
        got = await relationship_service.get_one(engine, rid)
        ev = got["rule_evidence"]
        assert ev["rule_id"] == "same-campaign"
        assert ev["inputs"]["campaign_name"] == "Corr Svc Camp"

    await _with_engine(svc_db, run)


# --------------------------------------------------------------------------- diamond + killchain


async def test_diamond_service_chain_and_observation_branches(svc_db: str) -> None:
    admin = _admin_id(await _sql(svc_db, "SELECT id, email FROM users"))

    async def run(engine: Any) -> None:  # noqa: ANN401
        actor_rows = await _sql(
            svc_db, "INSERT INTO threat_actor (name) VALUES ('Dia Svc A') RETURNING id"
        )
        a = UUID(str(actor_rows[0]["id"]))

        with pytest.raises(ValidationError):  # unresolvable entity type on role link
            await diamond_service.create_instance(
                engine, thread_id=None, previous_instance_id=None, confidence="assessed",
                complexity=2, multi_stage=False, extension=None, user_id=admin,
                roles=[{"role": "victim", "entity_type": "infrastructure",
                        "entity_id": str(a)}],
            )

        with pytest.raises(NotFoundError):  # unknown previous instance
            await diamond_service.create_instance(
                engine, thread_id=None, previous_instance_id=UUID(int=31),
                confidence="assessed", complexity=2, multi_stage=False, extension=None,
                user_id=admin,
                roles=[{"role": "adversary", "entity_type": "threat_actor", "entity_id": str(a)}],
            )

        head = await diamond_service.create_instance(
            engine, thread_id=None, previous_instance_id=None, confidence="suspected",
            complexity=2, multi_stage=True, extension="initial cut", user_id=admin,
            roles=[{"role": "adversary", "entity_type": "threat_actor", "entity_id": str(a)}],
        )
        hid = UUID(str(head["id"]))

        with pytest.raises(ValidationError):  # cross-thread chaining refused
            await diamond_service.create_instance(
                engine, thread_id=UUID(int=32), previous_instance_id=hid,
                confidence="assessed", complexity=3, multi_stage=False, extension=None,
                user_id=admin,
                roles=[{"role": "adversary", "entity_type": "threat_actor", "entity_id": str(a)}],
            )

        # Chaining without explicit thread inherits the predecessor's thread.
        link = await diamond_service.create_instance(
            engine, thread_id=None, previous_instance_id=hid, confidence="assessed",
            complexity=3, multi_stage=False, extension=None, user_id=admin,
            roles=[{"role": "adversary", "entity_type": "threat_actor", "entity_id": str(a)}],
        )
        assert link["thread_id"] == head["thread_id"]

        page = await diamond_service.list_instances(engine, thread_id=UUID(str(head["thread_id"])))
        assert [i["id"] for i in page["items"]] == [head["id"], link["id"]]  # oldest first

        with pytest.raises(NotFoundError):
            await diamond_service.get_instance(engine, UUID(int=33))

        # Kill chain: seen-order violation and unknown subject.
        with pytest.raises(ValidationError):
            await diamond_service.create_observation(
                engine, subject_type="threat_actor", subject_id=a, stage="delivery",
                observation_state="observed", observability_note=None,
                first_seen=datetime(2026, 11, 5, tzinfo=UTC),
                last_seen=datetime(2026, 11, 1, tzinfo=UTC),
                uncertainty=None, defensive_intervention=None, user_id=admin,
            )

        with pytest.raises(NotFoundError):
            await diamond_service.create_observation(
                engine, subject_type="threat_actor", subject_id=UUID(int=34),
                stage="delivery", observation_state="observed", observability_note=None,
                first_seen=None, last_seen=None, uncertainty=None,
                defensive_intervention=None, user_id=admin,
            )

        obs = await diamond_service.create_observation(
            engine, subject_type="threat_actor", subject_id=a, stage="installation",
            observation_state="absent", observability_note="no telemetry window",
            first_seen=None, last_seen=None, uncertainty=None,
            defensive_intervention="blocklist pushed", user_id=admin,
        )
        assert obs["observation_state"] == "absent"

        got = await diamond_service.list_observations(
            engine, subject_id=a, observation_state_filter="absent"
        )
        assert [o["id"] for o in got["items"]] == [obs["id"]]


# --------------------------------------------------------------------------- attribution


async def test_attribution_service_validation_and_level_lifecycle(svc_db: str) -> None:
    admin = _admin_id(await _sql(svc_db, "SELECT id, email FROM users"))

    async def run(engine: Any) -> None:  # noqa: ANN401
        actor_rows = await _sql(
            svc_db, "INSERT INTO threat_actor (name) VALUES ('Att Svc A') RETURNING id"
        )
        a = UUID(str(actor_rows[0]["id"]))
        src_rows = await _sql(
            svc_db, "INSERT INTO source (publisher, kind) VALUES ('SvcPub','osint')"
            " RETURNING id"
        )
        ev_rows = await _sql(
            svc_db, "INSERT INTO evidence (summary, source_id) VALUES ('att svc ev', $1)"
            " RETURNING id", str(src_rows[0]["id"]),
        )
        ev = UUID(str(ev_rows[0]["id"]))

        hyps = [{"id": "H1", "label": "one"}, {"id": "H2", "label": "two"}]

        with pytest.raises(NotFoundError):  # unknown subject actor
            await attribution_service.create(
                engine, question="Who did it? (unknown actor)", subject_actor_id=UUID(int=41),
                level="candidate", hypotheses=hyps, ach_matrix=None,
                alternatives_considered=None, evidence_ids=[], analyst_id=admin,
            )

        with pytest.raises(ValidationError):  # duplicate hypothesis ids
            await attribution_service.create(
                engine, question="Who did it? (dup hyps)", subject_actor_id=a,
                level="candidate",
                hypotheses=[{"id": "H1", "label": "one"}, {"id": "H1", "label": "dup"}],
                ach_matrix=None, alternatives_considered=None, evidence_ids=[], analyst_id=admin,
            )

        with pytest.raises(ValidationError):  # matrix rates undeclared hypothesis
            await attribution_service.create(
                engine, question="Who did it? (ghost rating)", subject_actor_id=a,
                level="candidate", hypotheses=hyps,
                ach_matrix={"rows": [{"ratings": {"H7": "consistent"}}]},
                alternatives_considered=None, evidence_ids=[], analyst_id=admin,
            )

        with pytest.raises(NotFoundError):  # matrix evidence_ref does not exist
            await attribution_service.create(
                engine, question="Who did it? (ghost ref)", subject_actor_id=a,
                level="candidate", hypotheses=hyps,
                ach_matrix={"rows": [{"evidence_ref": str(UUID(int=42)), "ratings": {}}]},
                alternatives_considered=None, evidence_ids=[], analyst_id=admin,
            )

        with pytest.raises(NotFoundError):  # attached evidence does not exist
            await attribution_service.create(
                engine, question="Who did it? (ghost ev)", subject_actor_id=a,
                level="candidate", hypotheses=hyps, ach_matrix=None,
                alternatives_considered=None, evidence_ids=[UUID(int=43)], analyst_id=admin,
            )

        st = await attribution_service.create(
            engine, question="Who did it? (valid)", subject_actor_id=a, level="candidate",
            hypotheses=hyps, ach_matrix={"rows": [{"evidence_ref": str(ev), "ratings": {
                "H1": "consistent"}}]},
            alternatives_considered="none", evidence_ids=[ev], analyst_id=admin,
        )
        sid = UUID(str(st["id"]))

        with pytest.raises(ValidationError):  # level change without rationale
            await attribution_service.set_level(engine, sid, "reasonable", None)

        leveled = await attribution_service.set_level(
            engine, sid, "reasonable", "corroboration"
        )
        assert leveled["level"] == "reasonable"

        with pytest.raises(NotFoundError):  # level change on unknown statement
            await attribution_service.set_level(engine, UUID(int=44), "confident", "why")

        page = await attribution_service.list_statements(engine, actor_id=a)
        assert any(UUID(str(s["id"])) == sid for s in page["items"])
        other = await attribution_service.list_statements(
            engine, actor_id=UUID(int=45)
        )
        assert all(UUID(str(s["id"])) != sid for s in other["items"])

    await _with_engine(svc_db, run)


# --------------------------------------------------------------------------- scoring


async def test_scoring_service_validation_and_honest_nulls(svc_db: str) -> None:
    admin = _admin_id(await _sql(svc_db, "SELECT id, email FROM users"))

    async def run(engine: Any) -> None:  # noqa: ANN401
        with pytest.raises(ValidationError):  # missing dimension key
            await scoring_service.create_weight_set(
                engine, weights={"capability": 0.5}, activate=False, user_id=admin
            )
        with pytest.raises(ValidationError):  # unknown key rejected — vocabulary is closed
            await scoring_service.create_weight_set(
                engine,
                weights={"capability": 0.2, "intent": 0.2, "opportunity": 0.2,
                         "target_relevance": 0.2, "activity": 0.2, "vibes": 0.2},
                activate=False, user_id=admin,
            )
        with pytest.raises(ValidationError):  # out-of-range weight
            await scoring_service.create_weight_set(
                engine,
                weights={"capability": 1.5, "intent": 0.2, "opportunity": 0.2,
                         "target_relevance": 0.2, "activity": 0.2},
                activate=False, user_id=admin,
            )

        active = await scoring_service.active_weight_set(engine)
        assert int(active["version"]) == 1

        ws2 = await scoring_service.create_weight_set(
            engine,
            weights={"capability": 0.4, "intent": 0.2, "opportunity": 0.2,
                     "target_relevance": 0.1, "activity": 0.1},
            activate=True, user_id=admin,
        )
        assert ws2["version"] == 2 and ws2["is_active"] is True
        assert int((await scoring_service.active_weight_set(engine))["version"]) == 2

        page = await scoring_service.list_weight_sets(engine)
        assert [w["version"] for w in page["items"]] == [1, 2]
        assert sum(1 for w in page["items"] if w["is_active"]) == 1

        # Scoring: unknown actor 404; empty record → honest nulls everywhere.
        with pytest.raises(NotFoundError):
            await scoring_service.threat_score(engine, UUID(int=51))

        actor_rows = await _sql(
            svc_db, "INSERT INTO threat_actor (name) VALUES ('Score Svc A') RETURNING id"
        )
        a = UUID(str(actor_rows[0]["id"]))
        result = await scoring_service.threat_score(engine, a)
        assert result["weights_version"] == 2
        dims = {d["name"]: d for d in result["dimensions"]}
        assert all(dims[n]["score"] is None for n in
                   ("capability", "intent", "opportunity", "target_relevance", "activity"))
        assert all(len(d["rationale"]) > 10 for d in dims.values())

    await _with_engine(svc_db, run)


# --------------------------------------------------------------------------- graph


async def test_graph_service_truncation_and_cycle_guard(svc_db: str) -> None:
    async def run(engine: Any) -> None:  # noqa: ANN401
        actor_rows = await _sql(
            svc_db, "INSERT INTO threat_actor (name) VALUES ('Graph Svc Root') RETURNING id"
        )
        root = UUID(str(actor_rows[0]["id"]))

        with pytest.raises(NotFoundError):  # unknown actor
            await graph_service.actor_graph(engine, UUID(int=61), depth=2)

        # Star of 7 peers → cap 5 renders, degree_total honest.
        peer_ids: list[str] = []
        for i in range(7):
            pr = await _sql(
                svc_db, "INSERT INTO threat_actor (name) VALUES ($1) RETURNING id", f"GS Peer {i}"
            )
            peer_ids.append(str(pr[0]["id"]))
        et = await _sql(
            svc_db, "SELECT id FROM edge_type_registry WHERE slug='shares-infrastructure'"
        )
        for pid in peer_ids:
            await _sql(
                svc_db,
                "INSERT INTO relationship (src_type, src_id, dst_type, dst_id, edge_type_id,"
                " confidence, review_state, created_by) VALUES ('threat_actor',$1,'threat_actor',"
                "$2,$3,'assessed','accepted','manual')",
                str(root), pid, str(et[0]["id"]),
            )

        g = await graph_service.actor_graph(engine, root, depth=1)
        assert len(g["nodes"]) == 6 and g["truncated"] is True
        rnode = next(n for n in g["nodes"] if n["id"] == str(root))
        assert rnode["degree_total"] == 7 and rnode["truncated"] is True

        # Cycle: triangle among three peers of root — each node once, induced edge closes it.
        p1, p2 = peer_ids[0], peer_ids[1]
        await _sql(
            svc_db,
            "INSERT INTO relationship (src_type, src_id, dst_type, dst_id, edge_type_id,"
            " confidence, review_state, created_by) VALUES ('threat_actor',$1,'threat_actor',"
            "$2,$3,'assessed','accepted','manual')",
            p1, p2, str(et[0]["id"]),
        )
        g2 = await graph_service.actor_graph(engine, root, depth=2)
        ids = [n["id"] for n in g2["nodes"]]
        assert len(ids) == len(set(ids))  # no node repeats despite the cycle

    await _with_engine(svc_db, run)


# --------------------------------------------------------------------------- attack matrix


async def test_attack_matrix_service_channels_and_deprecated(svc_db: str) -> None:
    async def run(engine: Any) -> None:  # noqa: ANN401
        with pytest.raises(NotFoundError):  # unknown actor
            await technique_service.attack_matrix(engine, UUID(int=71))

        actor_rows = await _sql(
            svc_db, "INSERT INTO threat_actor (name) VALUES ('Matrix Svc A') RETURNING id"
        )
        a = UUID(str(actor_rows[0]["id"]))
        empty = await technique_service.attack_matrix(engine, a)
        assert empty["tactics"] == []

        await _sql(
            svc_db,
            "INSERT INTO attack_technique (technique_id, name, matrix, source_name,"
            " collected_at, deprecated) VALUES ('T8001','Svc Tech','enterprise',"
            "'mitre-attack', now(), true)",
        )
        for basis in ("analyst", "rule-derived"):
            await _sql(
                svc_db,
                "INSERT INTO technique_mapping (actor_id, technique_id, technique_name,"
                " matrix, tactic, inference_basis) VALUES ($1,'T8001','Svc Tech',"
                "'enterprise','execution',$2)",
                str(a), basis,
            )

        body = await technique_service.attack_matrix(engine, a)
        cell = body["tactics"][0]["techniques"][0]
        assert cell["channels"] == ["inferred", "observed"]
        assert cell["deprecated"] is True and cell["mapping_count"] == 2

    await _with_engine(svc_db, run)


# --------------------------------------------------------------------------- analytics feeds


async def test_analytics_service_targeting_and_vuln_read_models(svc_db: str) -> None:
    async def run(engine: Any) -> None:  # noqa: ANN401
        a_rows = await _sql(
            svc_db, "INSERT INTO threat_actor (name) VALUES ('Analytics A') RETURNING id"
        )
        a = str(a_rows[0]["id"])
        g_rows = await _sql(
            svc_db,
            "INSERT INTO threat_actor (name, is_active) VALUES ('Analytics Gone', false)"
            " RETURNING id",
        )
        gone = str(g_rows[0]["id"])
        for actor, kind, value in (
            (a, "country", "US"), (gone, "country", "KP"), (a, "organization", "ACME")
        ):
            await _sql(
                svc_db,
                "INSERT INTO actor_target (actor_id, target_kind, value) VALUES ($1,$2,$3)",
                actor, kind, value,
            )

        summary = await analytics_service.targeting_summary(engine)
        assert {c["value"]: c["count"] for c in summary["countries"]} == {"US": 1}
        assert summary["sectors"] == []  # organization kind not part of the geo feed

        await _sql(
            svc_db,
            "INSERT INTO known_vulnerability (cve_id, name, date_added, ransomware,"
            " source_name, collected_at) VALUES ('CVE-2026-7777','Svc Vuln',"
            " '2026-05-01', false, 'other-feed', now())",
        )
        page = await analytics_service.list_vulnerabilities(
            engine, q="svc vuln", ransomware=None, kev=False, limit=10, offset=0
        )
        assert page["total"] == 1 and page["items"][0]["kev"] is False
        assert page["items"][0]["cvss_score"] is None

        none = await analytics_service.list_vulnerabilities(
            engine, q=None, ransomware=True, kev=None, limit=10, offset=0
        )
        assert none["total"] == 0

    await _with_engine(svc_db, run)


# --------------------------------------------------------------------------- dashboard layout


async def test_dashboard_service_registry_and_layout_concurrency(svc_db: str) -> None:
    async def run(engine: Any) -> None:  # noqa: ANN401
        reg = await dashboard_service.list_widgets(engine)
        assert {"collection-status", "top-actors"} <= {w["key"] for w in reg["items"]}

        uid = _admin_id(await _sql(svc_db, "SELECT id, email FROM users"))

        default = await dashboard_service.get_layout(engine, uid)
        assert default == {"layout": [], "version": 0}

        tile = {"widget_key": "top-actors", "x": 0, "y": 0, "w": 4, "h": 3}
        saved = await dashboard_service.put_layout(engine, uid, [tile], 0)
        assert saved["version"] == 1

        with pytest.raises(ConflictError):  # stale expected_version refused
            await dashboard_service.put_layout(engine, uid, [tile], 0)

        with pytest.raises(ValidationError):  # unknown widget_key never stored
            bad = {"widget_key": "no-such-widget", "x": 0, "y": 0, "w": 4, "h": 3}
            await dashboard_service.put_layout(engine, uid, [bad], 1)

        after = await dashboard_service.get_layout(engine, uid)
        assert after["version"] == 1 and after["layout"] == [tile]

    await _with_engine(svc_db, run)


# --------------------------------------------------------------------------- reports


async def test_report_service_lifecycle_freeze_and_publish_guards(svc_db: str) -> None:
    async def run(engine: Any) -> None:  # noqa: ANN401
        uid = _admin_id(await _sql(svc_db, "SELECT id, email FROM users"))
        sections = [{"heading": "J", "kind": "assessment", "text": "x"}]

        rep = await report_service.create(
            engine, title="Svc Report", report_type="strategic", tlp="GREEN",
            sections=sections, created_by=uid,
        )
        rid = UUID(str(rep["id"]))
        assert rep["status"] == "draft" and rep["sections"] == [  # references normalised to []
            {**sections[0], "references": []}
        ]

        with pytest.raises(NotFoundError):
            await report_service.get(engine, UUID(int=72))

        page = await report_service.list_reports(
            engine, report_type="strategic", status="draft", limit=10, offset=0
        )
        assert page["total"] == 1
        none = await report_service.list_reports(
            engine, report_type="tactical", status=None, limit=10, offset=0
        )
        assert none["total"] == 0

        with pytest.raises(ValidationError):  # empty body never publishes
            empty = await report_service.create(
                engine, title="Empty Svc", report_type="operational", tlp="CLEAR",
                sections=[], created_by=uid,
            )
            await report_service.publish(engine, UUID(str(empty["id"])))

        pub = await report_service.publish(engine, rid)
        assert pub["status"] == "published" and pub["published_at"] is not None

        with pytest.raises(ConflictError):  # frozen after publish
            await report_service.update(
                engine, rid, title="Drift", report_type="strategic", tlp="GREEN", sections=sections
            )
        with pytest.raises(ConflictError):  # double publish refused
            await report_service.publish(engine, rid)

        back = await report_service.redraft(engine, rid, actor_user_id=uid, is_admin=True)
        assert back["status"] == "draft"
        with pytest.raises(ConflictError):  # redraft only applies to published
            await report_service.redraft(engine, rid, actor_user_id=uid, is_admin=True)

        await report_service.publish(engine, rid)  # status check precedes authorship check
        with pytest.raises(PermissionDeniedError):  # same role, no authorship — refused
            await report_service.redraft(engine, rid, actor_user_id=UUID(int=73), is_admin=False)

    await _with_engine(svc_db, run)


# --------------------------------------------------------------------------- report references


async def test_report_service_reference_validation_and_resolution(svc_db: str) -> None:
    async def run(engine: Any) -> None:  # noqa: ANN401
        uid = _admin_id(await _sql(svc_db, "SELECT id, email FROM users"))
        actor_rows = await _sql(
            svc_db, "INSERT INTO threat_actor (name) VALUES ('Ref Svc Actor') RETURNING id"
        )
        aid = str(actor_rows[0]["id"])

        with pytest.raises(ValidationError):  # dangling ref named in the error
            await report_service.create(
                engine, title="Dangling Svc", report_type="tactical", tlp="CLEAR",
                sections=[{"heading": "h", "kind": "fact", "text": "t",
                           "references": [{"entity_type": "threat_actor",
                                           "entity_id": str(UUID(int=74))}]}],
                created_by=uid,
            )

        rep = await report_service.create(
            engine, title="Resolved Svc", report_type="tactical", tlp="CLEAR",
            sections=[{"heading": "h", "kind": "fact", "text": "t",
                       "references": [{"entity_type": "threat_actor", "entity_id": aid}]}],
            created_by=uid,
        )
        ref = rep["sections"][0]["references"][0]
        assert ref["label"] == "Ref Svc Actor"  # resolved on the write response too

        await _sql(svc_db, "UPDATE threat_actor SET name = 'Renamed Svc' WHERE id = $1", aid)
        fetched = await report_service.get(engine, UUID(str(rep["id"])))
        assert fetched["sections"][0]["references"][0]["label"] == "Renamed Svc"

    await _with_engine(svc_db, run)


# --------------------------------------------------------------------- report TLP boundary


async def test_report_service_tlp_boundary_write_and_publish(svc_db: str) -> None:
    async def run(engine: Any) -> None:  # noqa: ANN401
        uid = _admin_id(await _sql(svc_db, "SELECT id, email FROM users"))

        async def ev(tlp: str) -> str:
            src = await _sql(
                svc_db, "INSERT INTO source (publisher, kind)"
                " VALUES ('TlpSvcPub','osint') RETURNING id"
            )
            rows = await _sql(
                svc_db,
                "INSERT INTO evidence (summary, source_id, tlp_marking)"
                " VALUES ($1,$2,CAST($3 AS tlp_marking)) RETURNING id",
                f"svc {tlp}", str(src[0]["id"]), tlp,
            )
            return str(rows[0]["id"])

        red = await ev("RED")
        clear = await ev("CLEAR")

        def secs(*ids: str) -> list[dict[str, Any]]:
            return [{"heading": "h", "kind": "fact", "text": "t",
                     "references": [{"entity_type": "evidence", "entity_id": i} for i in ids]}]

        with pytest.raises(ValidationError):  # RED evidence never enters a CLEAR report
            await report_service.create(
                engine, title="Boundary Svc", report_type="operational", tlp="CLEAR",
                sections=secs(red), created_by=uid,
            )

        green = await ev("GREEN")
        rep = await report_service.create(
            engine, title="Boundary Svc OK", report_type="operational", tlp="AMBER",
            sections=secs(green, clear), created_by=uid,
        )
        assert len(rep["sections"][0]["references"]) == 2

        # Reclassification after drafting: render filters, publish refuses, down-mark restores.
        await _sql(svc_db, "UPDATE evidence SET tlp_marking = 'RED' WHERE id = $1", clear)
        fetched = await report_service.get(engine, UUID(str(rep["id"])))
        refs = fetched["sections"][0]["references"]
        assert all(str(r["entity_id"]) != clear for r in refs)

        with pytest.raises(ConflictError):
            await report_service.publish(engine, UUID(str(rep["id"])))

        await _sql(svc_db, "UPDATE evidence SET tlp_marking = 'GREEN' WHERE id = $1", clear)
        pub = await report_service.publish(engine, UUID(str(rep["id"])))
        assert pub["status"] == "published"

    await _with_engine(svc_db, run)


# --------------------------------------------------------------------------- report export


async def test_report_service_export_published_only_and_deterministic(svc_db: str) -> None:
    async def run(engine: Any) -> None:  # noqa: ANN401
        uid = _admin_id(await _sql(svc_db, "SELECT id, email FROM users"))
        rep = await report_service.create(
            engine, title="Svc Export", report_type="strategic", tlp="GREEN",
            sections=[{"heading": "J", "kind": "assessment", "text": "x"}], created_by=uid,
        )
        rid = UUID(str(rep["id"]))

        with pytest.raises(ConflictError):  # drafts never leave the boundary
            await report_service.export(engine, rid, fmt="md")
            await report_service.export(engine, rid, fmt="json")

        await report_service.publish(engine, rid)
        md1 = await report_service.export(engine, rid, fmt="md")
        md2 = await report_service.export(engine, rid, fmt="md")
        assert md1 == md2 and md1.splitlines()[0] == "**TLP:GREEN**"

        js = json.loads(await report_service.export(engine, rid, fmt="json"))
        assert list(js)[:2] == ["tlp", "title"]  # handling caveat precedes content

    await _with_engine(svc_db, run)
