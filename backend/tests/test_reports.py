"""P6-01 Report domain + lifecycle API (integration tier).

Reports are the intelligence-cycle output surface. Two integrity rules dominate: content kind
(fact / claim / assessment / hypothesis) is mandatory per section — readers must never guess
which they are getting — and published reports are immutable except for an explicit re-draft,
so a published assessment can never silently drift from what was distributed.
"""

from __future__ import annotations

import io
import json
from collections.abc import Iterator
from typing import Any
from uuid import uuid4

import asyncpg
import pytest
from asgi_lifespan import LifespanManager
from db_utils import dsn, env_file_value, fresh_database, pg_params, seed_users
from httpx import ASGITransport, AsyncClient

pytestmark = pytest.mark.integration

TEST_DB = "threatactors_reports"

USERS: list[tuple[str, str, str, str]] = [
    ("reports-admin@acme.example", "Reports-Admin-Pw1!", "admin", "GREEN"),
    ("reports-analyst@acme.example", "Reports-Analyst-Pw1!", "analyst", "AMBER"),
    ("reports-analyst2@acme.example", "Reports-Analyst2-Pw1!", "analyst", "AMBER"),
    ("reports-reader@acme.example", "Reports-Reader-Pw1!", "reader", "CLEAR"),
]


@pytest.fixture(scope="module")
def rep_db() -> Iterator[str]:
    yield from fresh_database(TEST_DB, seed=lambda d: seed_users(d, USERS))


@pytest.fixture(autouse=True)
def _rep_env(monkeypatch: pytest.MonkeyPatch, rep_db: str) -> None:
    monkeypatch.setenv("DATABASE_URL", dsn(rep_db))
    monkeypatch.setenv(
        "REDIS_URL",
        f"redis://:{env_file_value('REDIS_PASSWORD')}@127.0.0.1:{env_file_value('REDIS_PORT')}/18",
    )


@pytest.fixture
async def app():  # type: ignore[no-untyped-def]
    from app.main import create_app

    application = create_app()
    async with LifespanManager(application):
        yield application


async def _login(app, role: str) -> tuple[dict[str, str], dict[str, str]]:  # type: ignore[no-untyped-def]
    email = f"reports-{role}@acme.example"
    pw = {"admin": "Reports-Admin-Pw1!", "analyst": "Reports-Analyst-Pw1!",
          "analyst2": "Reports-Analyst2-Pw1!", "reader": "Reports-Reader-Pw1!"}[role]
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://rep.test") as ac:
        resp = await ac.post("/api/v1/auth/login", json={"email": email, "password": pw})
        assert resp.status_code == 200, resp.text
        cookies: dict[str, str] = {}
        for raw in resp.headers.get_list("set-cookie"):
            name_value = raw.split(";")[0]
            if "=" in name_value:
                k, v = name_value.split("=", 1)
                cookies[k.strip()] = v.strip()
    return cookies, {"X-CSRF-Token": cookies["csrf_token"]}


def _client(app):  # type: ignore[no-untyped-def]
    return AsyncClient(transport=ASGITransport(app=app), base_url="http://rep.test")


async def _sql(db: str, stmt: str, *args: Any) -> list[asyncpg.Record]:  # noqa: ANN401
    conn = await asyncpg.connect(**pg_params(db))  # type: ignore[arg-type]
    try:
        return list(await conn.fetch(stmt, *args))
    finally:
        await conn.close()


def _body(title: str = "APT26 Weekly", tlp: str = "AMBER") -> dict[str, Any]:
    return {
        "title": title,
        "report_type": "operational",
        "tlp": tlp,
        "sections": [
            {"heading": "Key judgement", "kind": "assessment",
             "text": "Actor likely retains access."},
            {"heading": "Observed activity", "kind": "fact", "text": "Three campaigns linked."},
        ],
    }


async def test_report_crud_lifecycle_and_audit(rep_db: str, app) -> None:  # type: ignore[no-untyped-def]
    cookies, hdrs = await _login(app, "analyst")

    async with _client(app) as ac:
        created = await ac.post("/api/v1/reports", cookies=cookies, headers=hdrs, json=_body())
        assert created.status_code == 201, created.text
        rid = created.json()["id"]
        assert created.json()["status"] == "draft" and len(created.json()["sections"]) == 2

        # Kind is mandatory vocabulary — free text kinds never enter storage.
        bad_kind = _body(title="Bad Kind")
        bad_kind["sections"][0]["kind"] = "vibes"
        r_bad = await ac.post("/api/v1/reports", cookies=cookies, headers=hdrs, json=bad_kind)
        assert r_bad.status_code == 422

        upd = await ac.put(
            f"/api/v1/reports/{rid}", cookies=cookies, headers=hdrs,
            json=_body(title="APT26 Weekly v2"),
        )
        assert upd.status_code == 200 and upd.json()["title"] == "APT26 Weekly v2"

        detail = await ac.get(f"/api/v1/reports/{rid}", cookies=cookies)
        assert detail.status_code == 200
        kinds = [s["kind"] for s in detail.json()["sections"]]
        assert kinds == ["assessment", "fact"]  # order preserved

        lst = await ac.get(
            "/api/v1/reports", params={"report_type": "operational", "status": "draft"},
            cookies=cookies,
        )
        assert rid in [r["id"] for r in lst.json()["items"]]

    audit = await _sql(
        rep_db, "SELECT action FROM audit_log WHERE target_type='report' AND target_id=$1", rid
    )
    actions = {a["action"] for a in audit}
    assert {"report.created", "report.updated"} <= actions


async def test_publish_requires_sections_and_freezes(rep_db: str, app) -> None:  # type: ignore[no-untyped-def]
    cookies, hdrs = await _login(app, "analyst")

    async with _client(app) as ac:
        empty = _body(title="Empty Report")
        empty["sections"] = []
        r_empty = await ac.post("/api/v1/reports", cookies=cookies, headers=hdrs, json=empty)
        assert r_empty.status_code == 201  # drafts may be empty scaffolds
        rid = r_empty.json()["id"]

        pub_fail = await ac.post(f"/api/v1/reports/{rid}/publish", cookies=cookies, headers=hdrs)
        assert pub_fail.status_code == 422  # publish requires ≥1 section

        await ac.put(
            f"/api/v1/reports/{rid}", cookies=cookies, headers=hdrs, json=_body(title="Filled")
        )
        pub = await ac.post(f"/api/v1/reports/{rid}/publish", cookies=cookies, headers=hdrs)
        assert pub.status_code == 200 and pub.json()["status"] == "published"

        # Published content is frozen — edits refused until explicit re-draft.
        frozen = await ac.put(
            f"/api/v1/reports/{rid}", cookies=cookies, headers=hdrs, json=_body(title="Drift")
        )
        assert frozen.status_code == 409

        redraft = await ac.post(f"/api/v1/reports/{rid}/redraft", cookies=cookies, headers=hdrs)
        assert redraft.status_code == 200 and redraft.json()["status"] == "draft"

    audit = await _sql(
        rep_db, "SELECT action FROM audit_log WHERE target_type='report' AND target_id=$1", rid
    )
    actions = {a["action"] for a in audit}
    assert {"report.published", "report.redrafted"} <= actions


async def test_reader_cannot_write_and_unknown_report_404(rep_db: str, app) -> None:  # type: ignore[no-untyped-def]
    cookies, hdrs = await _login(app, "reader")

    async with _client(app) as ac:
        r_create = await ac.post("/api/v1/reports", cookies=cookies, headers=hdrs, json=_body())
        assert r_create.status_code == 403

        r_read = await ac.get("/api/v1/reports", cookies=cookies)
        assert r_read.status_code == 200  # reads open to every role

        r_missing = await ac.get(f"/api/v1/reports/{uuid4()}", cookies=cookies)
        assert r_missing.status_code == 404


async def test_redraft_authority_is_author_or_admin(rep_db: str, app) -> None:  # type: ignore[no-untyped-def]
    author_cookies, author_hdrs = await _login(app, "analyst")
    other_cookies, other_hdrs = await _login(app, "analyst2")

    async with _client(app) as ac:
        created = await ac.post(
            "/api/v1/reports", cookies=author_cookies, headers=author_hdrs,
            json=_body(title="Authorship Report"),
        )
        rid = created.json()["id"]
        pub = await ac.post(f"/api/v1/reports/{rid}/publish", cookies=author_cookies,
                            headers=author_hdrs)
        assert pub.status_code == 200

        # A different analyst — same role, no authorship — cannot undo publication.
        stolen = await ac.post(
            f"/api/v1/reports/{rid}/redraft", cookies=other_cookies, headers=other_hdrs
        )
        assert stolen.status_code == 403

        # Admin may; the audit trail records who exercised it.
        admin_cookies, admin_hdrs = await _login(app, "admin")
        ok = await ac.post(f"/api/v1/reports/{rid}/redraft", cookies=admin_cookies,
                           headers=admin_hdrs)
        assert ok.status_code == 200 and ok.json()["status"] == "draft"

        # Author may re-draft their own.
        await ac.put(f"/api/v1/reports/{rid}", cookies=author_cookies, headers=author_hdrs,
                     json=_body(title="Authorship Report"))
        pub2 = await ac.post(f"/api/v1/reports/{rid}/publish", cookies=author_cookies,
                             headers=author_hdrs)
        assert pub2.status_code == 200
        own = await ac.post(
            f"/api/v1/reports/{rid}/redraft", cookies=author_cookies, headers=author_hdrs
        )
        assert own.status_code == 200


# --------------------------------------------------------------------------- references (P6-02)


async def _seed_ref_entities(db: str) -> dict[str, str]:
    src = await _sql(
        db, "INSERT INTO source (publisher, kind) VALUES ('RefPub','osint') RETURNING id"
    )
    ev = await _sql(
        db, "INSERT INTO evidence (summary, source_id) VALUES ('EvOne', $1) RETURNING id",
        str(src[0]["id"]),
    )
    actor = await _sql(db, "INSERT INTO threat_actor (name) VALUES ('Ref Actor') RETURNING id")
    peer = await _sql(db, "INSERT INTO threat_actor (name) VALUES ('Ref Peer') RETURNING id")
    camp = await _sql(db, "INSERT INTO campaign (name) VALUES ('Ref Campaign') RETURNING id")
    ass = await _sql(
        db,
        "INSERT INTO assessment (actor_id, statement, rationale, confidence, weights_version)"
        " VALUES ($1,'Assess One','because','probable',1) RETURNING id",
        str(actor[0]["id"]),
    )
    et = await _sql(db, "SELECT id FROM edge_type_registry WHERE slug='shares-infrastructure'")
    rel = await _sql(
        db,
        "INSERT INTO relationship (src_type, src_id, dst_type, dst_id, edge_type_id,"
        " confidence, review_state, created_by) VALUES ('threat_actor',$1,'threat_actor',"
        "$2,$3,'assessed','accepted','manual') RETURNING id",
        str(actor[0]["id"]), str(peer[0]["id"]), str(et[0]["id"]),
    )
    return {
        "evidence": str(ev[0]["id"]), "threat_actor": str(actor[0]["id"]),
        "campaign": str(camp[0]["id"]), "assessment": str(ass[0]["id"]),
        "relationship": str(rel[0]["id"]),
    }


async def test_section_references_validated_and_resolved(rep_db: str, app) -> None:  # type: ignore[no-untyped-def]
    ids = await _seed_ref_entities(rep_db)
    cookies, hdrs = await _login(app, "analyst")

    body = _body(title="Referenced Report")
    body["sections"][0]["references"] = [
        {"entity_type": t, "entity_id": v} for t, v in ids.items()
    ]

    async with _client(app) as ac:
        created = await ac.post("/api/v1/reports", cookies=cookies, headers=hdrs, json=body)
        assert created.status_code == 201, created.text
        rid = created.json()["id"]

        detail = (await ac.get(f"/api/v1/reports/{rid}", cookies=cookies)).json()
        refs = {r["entity_type"]: r for r in detail["sections"][0]["references"]}
        assert set(refs) == set(ids)
        assert refs["threat_actor"]["label"] == "Ref Actor"  # resolved read-time, not stored
        assert refs["evidence"]["label"] == "EvOne"
        assert refs["campaign"]["label"] == "Ref Campaign"
        assert "Assess One" in refs["assessment"]["label"]
        assert "shares-infrastructure" in refs["relationship"]["label"]

    # Renaming the actor must show through — labels are never frozen into the report.
    renamed = ids["threat_actor"]
    await _sql(rep_db, "UPDATE threat_actor SET name = 'Renamed Actor' WHERE id = $1", renamed)
    async with _client(app) as ac:
        detail2 = (await ac.get(f"/api/v1/reports/{rid}", cookies=cookies)).json()
        refs2 = {r["entity_type"]: r for r in detail2["sections"][0]["references"]}
        assert refs2["threat_actor"]["label"] == "Renamed Actor"


async def test_dangling_reference_rejected_naming_offender(rep_db: str, app) -> None:  # type: ignore[no-untyped-def]
    cookies, hdrs = await _login(app, "analyst")
    ghost = uuid4()

    body = _body(title="Dangling Report")
    body["sections"][0]["references"] = [{"entity_type": "threat_actor", "entity_id": str(ghost)}]

    async with _client(app) as ac:
        r = await ac.post("/api/v1/reports", cookies=cookies, headers=hdrs, json=body)
        assert r.status_code == 422
        text = r.text.lower()
        assert "threat_actor" in text and str(ghost).lower() in text

        # Unknown entity_type vocabulary is rejected at the boundary too.
        bad_kind = _body(title="Bad Ref Kind")
        bad_kind["sections"][0]["references"] = [
            {"entity_type": "spaceship", "entity_id": str(uuid4())}
        ]
        r2 = await ac.post("/api/v1/reports", cookies=cookies, headers=hdrs, json=bad_kind)
        assert r2.status_code == 422


# --------------------------------------------------------------------------- export (P6-04)


async def _publish_simple(app, cookies, hdrs, title: str = "Exportable") -> str:  # type: ignore[no-untyped-def]
    async with _client(app) as ac:
        created = await ac.post(
            "/api/v1/reports", cookies=cookies, headers=hdrs, json=_body(title=title)
        )
        rid = created.json()["id"]
        pub = await ac.post(f"/api/v1/reports/{rid}/publish", cookies=cookies, headers=hdrs)
        assert pub.status_code == 200
    return rid


async def test_draft_export_refused_published_only(rep_db: str, app) -> None:  # type: ignore[no-untyped-def]
    cookies, hdrs = await _login(app, "analyst")
    async with _client(app) as ac:
        created = await ac.post(
            "/api/v1/reports", cookies=cookies, headers=hdrs, json=_body(title="Draft Only")
        )
        rid = created.json()["id"]
        for fmt in ("md", "json", "docx", "pdf"):  # P6-05: binary formats share the gate
            r = await ac.get(f"/api/v1/reports/{rid}/export?format={fmt}", cookies=cookies)
            assert r.status_code == 409, f"{fmt}: {r.text}"


async def test_markdown_export_banner_sections_refs_and_stability(rep_db: str, app) -> None:  # type: ignore[no-untyped-def]
    cookies, hdrs = await _login(app, "analyst")
    actor = await _sql(
        rep_db, "INSERT INTO threat_actor (name) VALUES ('Export Actor') RETURNING id"
    )
    aid = str(actor[0]["id"])

    async with _client(app) as ac:
        created = await ac.post(
            "/api/v1/reports", cookies=cookies, headers=hdrs, json=_body(title="MD Export")
        )
        rid = created.json()["id"]
        body = _body(title="MD Export")
        body["sections"][0]["references"] = [{"entity_type": "threat_actor", "entity_id": aid}]
        await ac.put(f"/api/v1/reports/{rid}", cookies=cookies, headers=hdrs, json=body)
        await ac.post(f"/api/v1/reports/{rid}/publish", cookies=cookies, headers=hdrs)

        r = await ac.get(f"/api/v1/reports/{rid}/export?format=md", cookies=cookies)
        assert r.status_code == 200, r.text
        assert r.headers["content-type"].startswith("text/markdown")
        lines = r.text.splitlines()
        assert "TLP:AMBER" in lines[0]  # banner first — a reader sees handling before content
        assert "# MD Export" in r.text
        assert "Key judgement" in r.text and "[assessment]" in r.text  # kind labels rendered
        assert "Export Actor" in r.text and aid in r.text  # refs resolved, ids preserved

        # Deterministic: identical inputs → byte-identical output; no timestamps leak.
        r2 = await ac.get(f"/api/v1/reports/{rid}/export?format=md", cookies=cookies)
        assert r2.content == r.content
        detail = (await ac.get(f"/api/v1/reports/{rid}", cookies=cookies)).json()
        for ts in (detail["created_at"], detail["published_at"]):
            assert ts[:19] not in r.text


async def test_json_export_structure_and_stability(rep_db: str, app) -> None:  # type: ignore[no-untyped-def]
    cookies, hdrs = await _login(app, "analyst")
    rid = await _publish_simple(app, cookies, hdrs, title="JSON Export")

    async with _client(app) as ac:
        r = await ac.get(f"/api/v1/reports/{rid}/export?format=json", cookies=cookies)
        assert r.status_code == 200, r.text
        obj = json.loads(r.text)
        assert list(obj)[:2] == ["tlp", "title"]  # handling caveat precedes content
        assert obj["tlp"] == "AMBER" and obj["title"] == "JSON Export"
        sec = obj["sections"][0]
        assert sec["kind"] == "assessment" and sec["heading"] == "Key judgement"
        r2 = await ac.get(f"/api/v1/reports/{rid}/export?format=json", cookies=cookies)
        assert r2.content == r.content  # byte-stable


async def test_export_reader_allowed_and_bad_format_422(rep_db: str, app) -> None:  # type: ignore[no-untyped-def]
    analyst_cookies, analyst_hdrs = await _login(app, "analyst")
    rid = await _publish_simple(app, analyst_cookies, analyst_hdrs, title="Reader Export")

    reader_cookies, _ = await _login(app, "reader")
    async with _client(app) as ac:
        ok = await ac.get(f"/api/v1/reports/{rid}/export?format=md", cookies=reader_cookies)
        assert ok.status_code == 200 and "TLP:" in ok.text.splitlines()[0]

        bad = await ac.get(
            f"/api/v1/reports/{rid}/export?format=xml", cookies=reader_cookies
        )
        assert bad.status_code == 422  # unknown formats still rejected at the boundary


DOCX_MEDIA = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"


async def test_docx_export_structure_banner_and_refs(rep_db: str, app) -> None:  # type: ignore[no-untyped-def]
    """python-docx render must carry the same content contract as md/json: TLP banner first,
    title, section headings, kind labels, text and resolved references — parsed back out."""
    from docx import Document

    cookies, hdrs = await _login(app, "analyst")
    actor = await _sql(
        rep_db, "INSERT INTO threat_actor (name) VALUES ('Docx Actor') RETURNING id"
    )
    aid = str(actor[0]["id"])

    async with _client(app) as ac:
        created = await ac.post(
            "/api/v1/reports", cookies=cookies, headers=hdrs, json=_body(title="DOCX Export")
        )
        rid = created.json()["id"]
        body = _body(title="DOCX Export")
        body["sections"][0]["references"] = [{"entity_type": "threat_actor", "entity_id": aid}]
        await ac.put(f"/api/v1/reports/{rid}", cookies=cookies, headers=hdrs, json=body)
        await ac.post(f"/api/v1/reports/{rid}/publish", cookies=cookies, headers=hdrs)

        r = await ac.get(f"/api/v1/reports/{rid}/export?format=docx", cookies=cookies)
        assert r.status_code == 200, r.text
        assert r.headers["content-type"].startswith(DOCX_MEDIA)

        doc = Document(io.BytesIO(r.content))
        paras = [p.text for p in doc.paragraphs if p.text.strip()]
        assert "TLP:AMBER" in paras[0]  # handling caveat precedes content, same rule as md
        assert "DOCX Export" in paras[1]
        joined = "\n".join(paras)
        assert "Key judgement" in joined and "[assessment]" in joined  # kind labels rendered
        assert "Observed activity" in joined and "[fact]" in joined
        assert "Docx Actor" in joined and aid in joined  # refs resolved, ids preserved

        reader_cookies, _ = await _login(app, "reader")
        ok = await ac.get(f"/api/v1/reports/{rid}/export?format=docx", cookies=reader_cookies)
        assert ok.status_code == 200
        # ADR-025: docx container metadata (ZIP entry timestamps — python-docx stamps them
        # with the current time) is NOT part of the analytical record, so two renders are
        # not byte-comparable across a 2-second DOS-time tick (proven 2026-12-14: identical
        # same-tick, differing at byte 10 across — the exact CI failure index). The contract
        # ADR-025 defines for docx is parsed-back content equivalence; assert that instead
        # of the flaky byte equality (KI-023). The intent is preserved and strengthened:
        # the reader's render must equal the analyst's at the paragraph level.
        ok_paras = [p.text for p in Document(io.BytesIO(ok.content)).paragraphs if p.text.strip()]
        assert ok_paras == paras


async def test_pdf_export_media_type_magic_and_shared_blocks(rep_db: str, app) -> None:  # type: ignore[no-untyped-def]
    """PDF bytes are validated by container magic + the shared block model (single source of
    truth for all four formats); jsdom-style text extraction from PDF streams is out of scope."""
    from app.services import report_service

    cookies, hdrs = await _login(app, "analyst")
    rid = await _publish_simple(app, cookies, hdrs, title="PDF Export")

    async with _client(app) as ac:
        r = await ac.get(f"/api/v1/reports/{rid}/export?format=pdf", cookies=cookies)
        assert r.status_code == 200, r.text
        assert r.headers["content-type"].startswith("application/pdf")
        assert r.content[:5] == b"%PDF-" and len(r.content) > 1000

        reader_cookies, _ = await _login(app, "reader")
        ok = await ac.get(f"/api/v1/reports/{rid}/export?format=pdf", cookies=reader_cookies)
        assert ok.status_code == 200 and len(ok.content) > 1000

    # Content equivalence by construction: every renderer consumes the same block model, so
    # "same rendered content as md/json" is structural — blocks carry banner/title/sections.
    from uuid import UUID as _UUID

    eng = _engine(dsn(rep_db))
    try:
        report = await report_service.get(eng, _UUID(rid))
    finally:
        await eng.dispose()  # module-scoped DB teardown chokes on leaked pools
    blocks = report_service.export_blocks(report)
    assert blocks["tlp"] == "AMBER" and blocks["title"] == "PDF Export"
    assert [b["heading"] for b in blocks["sections"]] == ["Key judgement", "Observed activity"]
    assert blocks["sections"][0]["kind"] == "assessment"


def _engine(dsn_str: str):  # type: ignore[no-untyped-def]  # noqa: ANN202
    from sqlalchemy.ext.asyncio import create_async_engine

    return create_async_engine(dsn_str)
