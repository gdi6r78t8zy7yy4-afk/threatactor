"""P5-03 Timeline + targeting-map + vulnerability overview feeds (integration tier).

These are the read models for Phase 5 visualisation. Two invariants matter more than shape:
archived actors never inflate an aggregation (a merged-away actor's targeting profile must not
count twice), and enrichment is additive — a CVE without NVD/EPSS rows still lists, with nulls
rather than vanishing from the overview.
"""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any

import asyncpg
import pytest
from asgi_lifespan import LifespanManager
from db_utils import dsn, env_file_value, fresh_database, pg_params, seed_users
from httpx import ASGITransport, AsyncClient

pytestmark = pytest.mark.integration

TEST_DB = "threatactors_feeds"

USERS: list[tuple[str, str, str, str]] = [
    ("feeds-admin@acme.example", "Feeds-Admin-Pw1!", "admin", "GREEN"),
    ("feeds-reader@acme.example", "Feeds-Reader-Pw1!", "reader", "CLEAR"),
]


@pytest.fixture(scope="module")
def feeds_db() -> Iterator[str]:
    yield from fresh_database(TEST_DB, seed=lambda d: seed_users(d, USERS))


@pytest.fixture(autouse=True)
def _feeds_env(monkeypatch: pytest.MonkeyPatch, feeds_db: str) -> None:
    monkeypatch.setenv("DATABASE_URL", dsn(feeds_db))
    monkeypatch.setenv(
        "REDIS_URL",
        f"redis://:{env_file_value('REDIS_PASSWORD')}@127.0.0.1:{env_file_value('REDIS_PORT')}/1",
    )


@pytest.fixture
async def app():  # type: ignore[no-untyped-def]
    from app.main import create_app

    application = create_app()
    async with LifespanManager(application):
        yield application


async def _login(app, role: str) -> dict[str, str]:  # type: ignore[no-untyped-def]
    email = f"feeds-{role}@acme.example"
    pw = {"admin": "Feeds-Admin-Pw1!", "reader": "Feeds-Reader-Pw1!"}[role]
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://feeds.test") as ac:
        resp = await ac.post("/api/v1/auth/login", json={"email": email, "password": pw})
        assert resp.status_code == 200, resp.text
        cookies: dict[str, str] = {}
        for raw in resp.headers.get_list("set-cookie"):
            name_value = raw.split(";")[0]
            if "=" in name_value:
                k, v = name_value.split("=", 1)
                cookies[k.strip()] = v.strip()
    return cookies


def _client(app):  # type: ignore[no-untyped-def]
    return AsyncClient(transport=ASGITransport(app=app), base_url="http://feeds.test")


async def _sql(db: str, stmt: str, *args: Any) -> list[asyncpg.Record]:  # noqa: ANN401
    conn = await asyncpg.connect(**pg_params(db))  # type: ignore[arg-type]
    try:
        return list(await conn.fetch(stmt, *args))
    finally:
        await conn.close()


async def _actor(db: str, name: str, active: bool = True) -> str:
    rows = await _sql(
        db, "INSERT INTO threat_actor (name, is_active) VALUES ($1,$2) RETURNING id",
        name, active,
    )
    return str(rows[0]["id"])


# --------------------------------------------------------------------------- timeline


async def test_campaign_timeline_bounds_and_archived_exclusion(
    feeds_db: str, app  # type: ignore[no-untyped-def]
) -> None:
    c1_rows = await _sql(
        feeds_db, "INSERT INTO campaign (name) VALUES ('Timeline One') RETURNING id"
    )
    c1 = c1_rows[0]["id"]
    await _sql(feeds_db, "INSERT INTO campaign (name) VALUES ('Timeline Empty')")
    a1 = await _actor(feeds_db, "TL Actor Early")
    a2 = await _actor(feeds_db, "TL Actor Late")
    gone = await _actor(feeds_db, "TL Actor Archived", active=False)
    for actor, day in ((a1, "2026-01-05"), (a2, "2026-03-20"), (gone, "2026-02-10")):
        await _sql(
            feeds_db,
            "INSERT INTO actor_campaign (campaign_id, actor_id, added_at)"
            " VALUES ($1,$2, $3::timestamptz)",
            str(c1), actor, datetime.fromisoformat(day).replace(tzinfo=UTC),
        )

    cookies = await _login(app, "reader")
    async with _client(app) as ac:
        resp = await ac.get("/api/v1/campaigns/timeline", cookies=cookies)
        assert resp.status_code == 200, resp.text
        items = {c["name"]: c for c in resp.json()["items"]}

    one = items["Timeline One"]
    # Bounds come from recorded involvement (added_at), archived actor excluded.
    assert one["first_seen"].startswith("2026-01-05") and one["last_seen"].startswith("2026-03-20")
    names = {a["name"] for a in one["actors"]}
    assert names == {"TL Actor Early", "TL Actor Late"}

    empty = items["Timeline Empty"]
    assert empty["actors"] == [] and empty["first_seen"] is None


# --------------------------------------------------------------------------- targeting


async def test_targeting_summary_aggregation_excludes_archived(
    feeds_db: str, app  # type: ignore[no-untyped-def]
) -> None:
    a1 = await _actor(feeds_db, "Target A")
    a2 = await _actor(feeds_db, "Target B")
    gone = await _actor(feeds_db, "Target Archived", active=False)
    for actor, kind, value in (
        (a1, "country", "RU"), (a1, "sector", "Finance"),
        (a2, "country", "RU"), (a2, "country", "DE"),
        (gone, "country", "CN"),  # archived — must not count
    ):
        await _sql(
            feeds_db, "INSERT INTO actor_target (actor_id, target_kind, value) VALUES ($1,$2,$3)",
            actor, kind, value,
        )

    cookies = await _login(app, "reader")
    async with _client(app) as ac:
        resp = await ac.get("/api/v1/targeting/summary", cookies=cookies)
        assert resp.status_code == 200, resp.text
        body = resp.json()

    countries = {c["value"]: c["count"] for c in body["countries"]}
    assert countries == {"RU": 2, "DE": 1} and "CN" not in countries
    sectors = {s["value"]: s["count"] for s in body["sectors"]}
    assert sectors == {"Finance": 1}


async def test_targeting_summary_sector_filter_scopes_countries(
    feeds_db: str, app  # type: ignore[no-untyped-def]
) -> None:
    """Targeting map sector filter (P5-07): with ?sector=Finance the choropleth must count only
    actors that target Finance. Sectors stay unfiltered so the picker never loses options."""
    # Module-scoped DB: values must not collide with the aggregation test above.
    a1 = await _actor(feeds_db, "Sector A")
    a2 = await _actor(feeds_db, "Sector B")
    for actor, kind, value in (
        (a1, "country", "FR"), (a1, "sector", "Media"),
        (a2, "country", "FR"), (a2, "country", "ES"), (a2, "sector", "Energy"),
    ):
        await _sql(
            feeds_db, "INSERT INTO actor_target (actor_id, target_kind, value) VALUES ($1,$2,$3)",
            actor, kind, value,
        )

    cookies = await _login(app, "reader")
    async with _client(app) as ac:
        resp = await ac.get("/api/v1/targeting/summary?sector=Media", cookies=cookies)
        assert resp.status_code == 200, resp.text
        body = resp.json()

    countries = {c["value"]: c["count"] for c in body["countries"]}
    # Only a1 targets Media → its FR counts; a2's FR/ES drop out.
    assert countries.get("FR") == 1 and "ES" not in countries
    sectors = {s["value"]: s["count"] for s in body["sectors"]}
    assert {("Media", 1), ("Energy", 1)} <= set(sectors.items())


# --------------------------------------------------------------------------- vulnerabilities


async def test_vulnerability_overview_list_filter_pagination(
    feeds_db: str, app  # type: ignore[no-untyped-def]
) -> None:
    await _sql(
        feeds_db,
        "INSERT INTO known_vulnerability (cve_id, vendor, product, name, date_added,"
        " ransomware, source_name, collected_at) VALUES"
        " ('CVE-2026-0001','AcmeV','Widget','Widget RCE', '2026-01-01', true,"
        " 'cisa-kev', now()),"
        " ('CVE-2025-9999','OtherV','Gadget','Gadget XSS', '2025-11-01', false,"
        " 'cisa-kev', now())",
    )
    await _sql(
        feeds_db,
        "INSERT INTO cve_enrichment (cve_id, cvss_score, epss, epss_percentile)"
        " VALUES ('CVE-2026-0001', 9.8, 0.94, 0.99)",
    )

    cookies = await _login(app, "reader")
    async with _client(app) as ac:
        r_all = await ac.get("/api/v1/vulnerabilities", cookies=cookies)
        assert r_all.status_code == 200, r_all.text
        body = r_all.json()
        assert body["total"] == 2
        by_cve = {v["cve_id"]: v for v in body["items"]}
        enriched = by_cve["CVE-2026-0001"]
        assert enriched["kev"] is True and enriched["ransomware"] is True
        assert enriched["cvss_score"] == pytest.approx(9.8)
        assert enriched["epss"] == pytest.approx(0.94)
        # Unenriched CVE still lists — nulls, not disappearance.
        plain = by_cve["CVE-2025-9999"]
        assert plain["cvss_score"] is None and plain["epss"] is None

        r_filter = await ac.get("/api/v1/vulnerabilities", params={"q": "Gadget"}, cookies=cookies)
        assert [v["cve_id"] for v in r_filter.json()["items"]] == ["CVE-2025-9999"]

        r_ran = await ac.get(
            "/api/v1/vulnerabilities", params={"ransomware": "true"}, cookies=cookies
        )
        assert [v["cve_id"] for v in r_ran.json()["items"]] == ["CVE-2026-0001"]

        r_page = await ac.get(
            "/api/v1/vulnerabilities", params={"limit": 1, "offset": 1}, cookies=cookies
        )
        assert r_page.json()["total"] == 2 and len(r_page.json()["items"]) == 1


# --------------------------------------------------------------------------- top actors


async def test_top_actors_ranks_by_activity_dimension(feeds_db: str, app) -> None:  # type: ignore[no-untyped-def]
    """P5-05 widget feed: batch activity ranking mirroring scoring_service's formula —
    min(100, 20×observations/90d), inactive actors excluded (never inflate), zero-observation
    actors unassessable and absent, ties broken by name for determinism."""
    cap_big = await _actor(feeds_db, "CAP-Big")      # 6 obs → capped at 100
    hi = await _actor(feeds_db, "TOP-Hi")            # 3 obs → 60
    mid = await _actor(feeds_db, "TOP-Mid")          # 2 obs → 40
    alpha = await _actor(feeds_db, "TOP-Alpha")      # 1 obs → 20 (tie: name ASC first)
    zulu = await _actor(feeds_db, "TOP-Zulu")        # 1 obs → 20
    off = await _actor(feeds_db, "TOP-Inactive", active=False)  # 5 obs but archived away
    await _actor(feeds_db, "TOP-None")               # zero obs → unassessable, absent

    for aid, n in ((cap_big, 6), (hi, 3), (mid, 2), (alpha, 1), (zulu, 1), (off, 5)):
        for _ in range(n):
            await _sql(
                feeds_db,
                "INSERT INTO killchain_observation (subject_type, subject_id, stage,"
                " observation_state) VALUES ('threat_actor',$1,'delivery','observed')",
                aid,
            )

    cookies = await _login(app, "reader")
    async with _client(app) as ac:
        resp = await ac.get("/api/v1/analytics/top-actors", params={"limit": 10}, cookies=cookies)
        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert body["dimension"] == "activity"

        names = [i["name"] for i in body["items"]]
        assert names == ["CAP-Big", "TOP-Hi", "TOP-Mid", "TOP-Alpha", "TOP-Zulu"]
        scores = {i["name"]: i["score"] for i in body["items"]}
        assert scores == {"CAP-Big": 100, "TOP-Hi": 60, "TOP-Mid": 40,
                          "TOP-Alpha": 20, "TOP-Zulu": 20}

        top = body["items"][0]
        assert str(top["actor_id"]) == cap_big
        assert "90 days" in top["rationale"] and "cap 100" in top["rationale"]

        r_lim = await ac.get("/api/v1/analytics/top-actors", params={"limit": 2}, cookies=cookies)
        assert [i["name"] for i in r_lim.json()["items"]] == ["CAP-Big", "TOP-Hi"]


async def test_top_actors_rejects_unbatchable_dimension(feeds_db: str, app) -> None:  # type: ignore[no-untyped-def]
    """Only 'activity' is batchable server-side today; other dimensions need per-actor
    computation and are refused honestly rather than approximated."""
    cookies = await _login(app, "reader")
    async with _client(app) as ac:
        resp = await ac.get(
            "/api/v1/analytics/top-actors", params={"dimension": "capability"}, cookies=cookies
        )
        assert resp.status_code == 422
