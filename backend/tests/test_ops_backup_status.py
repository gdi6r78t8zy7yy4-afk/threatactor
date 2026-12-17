"""P9-05 GET /api/v1/ops/backup-status — admin-only backup freshness (integration tier).

PM hard requirement: the endpoint (and the P9-05b widget it feeds) must surface BOTH
last-drill-status.json AND last-copy-status.json with freshness semantics — a stale copy
file is the SOLE detection path for a silently-dead off-host leg. File-missing is an
explicit `not-running` state (200 — the backup profiles are opt-in, not an error), never
a 500. Staleness uses the same documented window as scripts/ops-status.sh: OPS_FRESHNESS_
SECONDS, default 172800 (48h = 2× the daily interval — RUNBOOK monitoring-hook convention).

Fixtures follow the test_dashboard.py/test_authz.py idiom: throwaway DB + seeded users +
autouse env fixture; the status-file dir is a real tmp directory injected via OPS_STATUS_DIR
(the endpoint reads it per request, exactly like the api container reads its /dumps mount).
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from asgi_lifespan import LifespanManager
from db_utils import dsn, env_file_value, fresh_database, seed_users
from httpx import ASGITransport, AsyncClient

pytestmark = pytest.mark.integration

TEST_DB = "threatactors_ops_status"
REDIS_DB_INDEX = 21  # free module index (1–15, 17–20 are taken by other suites)

USERS: list[tuple[str, str, str, str]] = [
    ("ops-admin@acme.example", "Ops-Admin-Pw1!", "admin", "GREEN"),
    ("ops-analyst@acme.example", "Ops-Analyst-Pw1!", "analyst", "AMBER"),
    ("ops-reader@acme.example", "Ops-Reader-Pw1!", "reader", "CLEAR"),
]

ROUTE = "/api/v1/ops/backup-status"
DRILL_FILE = "last-drill-status.json"
COPY_FILE = "last-copy-status.json"
LEG_KEYS = {"state", "ts", "detail"}


@pytest.fixture(scope="module")
def ops_db() -> Iterator[str]:
    yield from fresh_database(TEST_DB, seed=lambda d: seed_users(d, USERS))


@pytest.fixture(scope="module")
def status_dir(tmp_path_factory: pytest.TempPathFactory) -> Path:
    return tmp_path_factory.mktemp("ops-status-dir")


@pytest.fixture(autouse=True)
def _ops_env(
    monkeypatch: pytest.MonkeyPatch, ops_db: str, status_dir: Path
) -> None:
    monkeypatch.setenv("DATABASE_URL", dsn(ops_db))
    monkeypatch.setenv(
        "REDIS_URL",
        f"redis://:{env_file_value('REDIS_PASSWORD')}@127.0.0.1:"
        f"{env_file_value('REDIS_PORT')}/{REDIS_DB_INDEX}",
    )
    monkeypatch.setenv("OPS_STATUS_DIR", str(status_dir))
    # Clean slate: the endpoint reads fixed file names — each test owns the dir state.
    for child in status_dir.iterdir():
        child.unlink()


@pytest.fixture
async def app():  # type: ignore[no-untyped-def]
    from app.main import create_app

    application = create_app()
    async with LifespanManager(application):
        yield application


async def _login(app, role: str) -> dict[str, str]:  # type: ignore[no-untyped-def]
    email = f"ops-{role}@acme.example"
    pw = {
        "admin": "Ops-Admin-Pw1!",
        "analyst": "Ops-Analyst-Pw1!",
        "reader": "Ops-Reader-Pw1!",
    }[role]
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://ops.test") as ac:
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
    return AsyncClient(transport=ASGITransport(app=app), base_url="http://ops.test")


def _status_line(ok: bool, ts: datetime, detail: str) -> str:
    """Byte-format of the producers (scheduled-backup.sh / offhost-replicate.sh):
    printf '{"ok": %s, "ts": "%s", "detail": "%s"}\\n' — pinned so fixtures exercise
    the real parse path (whitespace-exact single spaces around the colons)."""
    return '{{"ok": {}, "ts": "{}", "detail": "{}"}}\n'.format(
        "true" if ok else "false", ts.strftime("%Y-%m-%dT%H:%M:%SZ"), detail
    )


def _write(status_dir: Path, name: str, ok: bool, age_seconds: float, detail: str) -> None:
    ts = datetime.now(UTC) - timedelta(seconds=age_seconds)
    (status_dir / name).write_text(_status_line(ok, ts, detail))


# --------------------------------------------------------------------------- registration


async def test_backup_status_route_is_registered(app) -> None:  # type: ignore[no-untyped-def]
    schema = app.openapi()
    assert ROUTE in schema["paths"], "the ops backup-status route must be registered"
    assert "get" in schema["paths"][ROUTE]


# --------------------------------------------------------------------------- happy path


async def test_admin_gets_both_legs_with_freshness(app, status_dir: Path) -> None:  # type: ignore[no-untyped-def]
    _write(status_dir, DRILL_FILE, True, 60, "capture verified - checksum match")
    _write(status_dir, COPY_FILE, True, 120, "copy is up to date")

    cookies = await _login(app, "admin")
    async with _client(app) as ac:
        resp = await ac.get(ROUTE, cookies=cookies)

    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert set(body) == {"drill", "copy", "generated_at"}
    assert body["drill"]["state"] == "ok"
    assert body["copy"]["state"] == "ok"
    for leg in (body["drill"], body["copy"]):
        assert set(leg) == LEG_KEYS
        assert isinstance(leg["ts"], str) and leg["ts"].endswith("Z")
        assert "checksum match" in leg["detail"] or "up to date" in leg["detail"]
    # generated_at is a real UTC timestamp, not the status-file ts.
    assert datetime.fromisoformat(body["generated_at"].replace("Z", "+00:00"))


# --------------------------------------------------------------------------- authz


async def test_analyst_and_reader_are_denied(app, status_dir: Path) -> None:  # type: ignore[no-untyped-def]
    _write(status_dir, DRILL_FILE, True, 60, "ok")
    _write(status_dir, COPY_FILE, True, 60, "ok")

    for role in ("analyst", "reader"):
        cookies = await _login(app, role)
        async with _client(app) as ac:
            resp = await ac.get(ROUTE, cookies=cookies)
        assert resp.status_code == 403, f"{role}: expected 403, got {resp.status_code}"

    async with _client(app) as ac:
        resp = await ac.get(ROUTE)
    assert resp.status_code == 401, f"unauthenticated: expected 401, got {resp.status_code}"


# --------------------------------------------------------------------------- not-running


async def test_missing_files_are_not_running_not_500(app) -> None:  # type: ignore[no-untyped-def]
    # The dir exists but is empty: neither backup profile ever ran (opt-in posture).
    cookies = await _login(app, "admin")
    async with _client(app) as ac:
        resp = await ac.get(ROUTE, cookies=cookies)

    assert resp.status_code == 200, f"file-missing must be 200 not-running, got {resp.status_code}"
    body = resp.json()
    assert body["drill"]["state"] == "not-running"
    assert body["copy"]["state"] == "not-running"
    assert body["drill"]["ts"] is None
    assert body["copy"]["ts"] is None
    assert "not running" in body["drill"]["detail"].lower()
    assert "not running" in body["copy"]["detail"].lower()


async def test_unreadable_status_dir_is_failed_not_500(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # A FILE where the directory should be: every read raises OSError — must degrade to
    # per-leg `failed` states with 200, never a 500. The app is built AFTER the override
    # (settings are captured at create_app time), so this test does not use the app fixture.
    blocker = tmp_path / "i-am-a-file"
    blocker.write_text("not a directory")
    monkeypatch.setenv("OPS_STATUS_DIR", str(blocker))
    from app.core.config import get_settings

    get_settings.cache_clear()
    from app.main import create_app

    application = create_app()
    async with LifespanManager(application):
        cookies = await _login(application, "admin")
        async with _client(application) as ac:
            resp = await ac.get(ROUTE, cookies=cookies)

    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["drill"]["state"] == "failed"
    assert body["copy"]["state"] == "failed"


# --------------------------------------------------------------------------- failed / stale


async def test_ok_false_is_failed_state_with_producer_detail(app, status_dir: Path) -> None:  # type: ignore[no-untyped-def]
    _write(status_dir, DRILL_FILE, False, 30, "drill failed for x.dump - capture kept")
    # copy leg absent on purpose: the two legs are independent (PM dual-file requirement).

    cookies = await _login(app, "admin")
    async with _client(app) as ac:
        resp = await ac.get(ROUTE, cookies=cookies)

    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["drill"]["state"] == "failed"
    assert "drill failed" in body["drill"]["detail"]
    assert body["drill"]["ts"] is not None  # the failed run's ts is still reported
    assert body["copy"]["state"] == "not-running"


async def test_stale_ok_is_stale_state(app, status_dir: Path) -> None:  # type: ignore[no-untyped-def]
    # Default window is 48h (172800s). 72h old ⇒ stale; 60s old ⇒ ok (pinned below too).
    _write(status_dir, DRILL_FILE, True, 72 * 3600, "capture verified")
    _write(status_dir, COPY_FILE, True, 60, "copy is up to date")

    cookies = await _login(app, "admin")
    async with _client(app) as ac:
        resp = await ac.get(ROUTE, cookies=cookies)

    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["drill"]["state"] == "stale", body["drill"]
    assert body["copy"]["state"] == "ok", body["copy"]


async def test_malformed_status_file_is_failed_not_500(app, status_dir: Path) -> None:  # type: ignore[no-untyped-def]
    (status_dir / DRILL_FILE).write_text("this is not json at all\x00\xff")
    _write(status_dir, COPY_FILE, True, 60, "ok")

    cookies = await _login(app, "admin")
    async with _client(app) as ac:
        resp = await ac.get(ROUTE, cookies=cookies)

    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["drill"]["state"] == "failed"
    assert "json" in body["drill"]["detail"].lower()
    assert body["copy"]["state"] == "ok"


# --------------------------------------------------------------------------- QA-17 folds
# F-05-02: deeply-nested JSON → json.loads raises RecursionError (a RuntimeError, NOT
# caught by `except ValueError`) which unwound to HTTP 500 — the never-500 contract
# must hold for ALL malformed input.
# F-05-03: no size bound on the status-file READ and no bound on the ok/failed-path
# detail — QA proved a 5 MB detail echoed in full and a multi-GB file would load into
# api memory per admin request. The malformed-path snippet was already bounded (160).
# F-05-05: the null-ts path had no suite pin (QA verified the behaviour manually).


async def test_deeply_nested_json_is_failed_not_500(app, status_dir: Path) -> None:
    # F-05-02. QA reproduced end-to-end with a 200k-'[' file (HTTP 500 proven). This
    # pins the parse-recursion class UNDER the read bound (30k '[' reliably raises
    # RecursionError from json.loads on this interpreter — a RuntimeError, NOT caught
    # by `except ValueError`); the oversize 200k-class file is pinned by
    # test_oversize_status_file_is_failed_not_loaded below.
    (status_dir / DRILL_FILE).write_text("[" * 30000)
    _write(status_dir, COPY_FILE, True, 60, "ok")

    cookies = await _login(app, "admin")
    async with _client(app) as ac:
        resp = await ac.get(ROUTE, cookies=cookies)

    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["drill"]["state"] == "failed"
    assert body["copy"]["state"] == "ok"  # legs independent


async def test_oversize_status_file_is_failed_not_loaded(app, status_dir: Path) -> None:
    # F-05-03: the READ must be bounded — an oversize file (tampered/corrupt volume;
    # producers cap detail at 300 bytes) degrades to `failed`, never loaded in full.
    (status_dir / DRILL_FILE).write_text("x" * (70 * 1024))  # > the 64 KiB bound
    _write(status_dir, COPY_FILE, True, 60, "ok")

    cookies = await _login(app, "admin")
    async with _client(app) as ac:
        resp = await ac.get(ROUTE, cookies=cookies)

    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["drill"]["state"] == "failed"
    assert "too large" in (body["drill"]["detail"] or "").lower(), body["drill"]
    assert body["copy"]["state"] == "ok"


async def test_producer_detail_is_bounded_on_all_paths(app, status_dir: Path) -> None:
    # F-05-03: detail echoing must be bounded on the ok AND ok=false paths (the
    # malformed path was already bounded at 160). Both legs here are far under the
    # read bound — only the detail bound can save them.
    _write(status_dir, DRILL_FILE, True, 60, "D" * 5000)
    _write(status_dir, COPY_FILE, False, 30, "E" * 5000)

    cookies = await _login(app, "admin")
    async with _client(app) as ac:
        resp = await ac.get(ROUTE, cookies=cookies)

    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["drill"]["state"] == "ok"
    assert body["copy"]["state"] == "failed"
    # Bounded: 160-char budget + a small truncation marker allowance.
    for leg in ("drill", "copy"):
        detail = body[leg]["detail"]
        assert detail is not None
        assert len(detail) <= 200, f"{leg} detail unbounded: {len(detail)} chars"
        assert detail.startswith(("D" * 100, "E" * 100)), detail[:40]


async def test_null_ts_is_failed_and_legs_stay_independent(app, status_dir: Path) -> None:
    # F-05-05: pin the null/missing-ts path ({"ok": true, "ts": null} → failed). The
    # behaviour is correct today (QA verified manually) — the pin was missing, so a
    # refactor of _parse_ts/the ts check could regress it with all other tests green.
    (status_dir / DRILL_FILE).write_text('{"ok": true, "ts": null, "detail": "x"}\n')
    _write(status_dir, COPY_FILE, True, 60, "ok")

    cookies = await _login(app, "admin")
    async with _client(app) as ac:
        resp = await ac.get(ROUTE, cookies=cookies)

    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["drill"]["state"] == "failed"
    assert "ts" in (body["drill"]["detail"] or "").lower(), body["drill"]
    assert body["copy"]["state"] == "ok"  # legs independent (PM dual-file requirement)


# --------------------------------------------------------------------------- window + defaults


async def test_freshness_window_is_overridable_via_env(
    monkeypatch: pytest.MonkeyPatch, ops_db: str, status_dir: Path
) -> None:  # type: ignore[no-untyped-def]
    # The window must be the SAME documented knob as scripts/ops-status.sh:
    # OPS_FRESHNESS_SECONDS. Build the app AFTER the override so settings pick it up.
    monkeypatch.setenv("OPS_FRESHNESS_SECONDS", "120")
    from app.core.config import get_settings

    get_settings.cache_clear()
    from app.main import create_app

    application = create_app()
    async with LifespanManager(application):
        cookies = await _login(application, "admin")
        async with _client(application) as ac:
            _write(status_dir, DRILL_FILE, True, 300, "capture verified")
            stale = await ac.get(ROUTE, cookies=cookies)
            assert stale.json()["drill"]["state"] == "stale", stale.text

            _write(status_dir, DRILL_FILE, True, 60, "capture verified")
            fresh = await ac.get(ROUTE, cookies=cookies)
            assert fresh.json()["drill"]["state"] == "ok", fresh.text


def test_default_dir_and_window_are_the_documented_convention(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Pins the shared script↔endpoint convention: /dumps + 172800s (48h = 2× the daily
    # interval — RUNBOOK hook pattern). The script defaults are pinned in
    # test_ops_status_script.py; changing one side without the other fails here.
    monkeypatch.delenv("OPS_STATUS_DIR", raising=False)
    monkeypatch.delenv("OPS_FRESHNESS_SECONDS", raising=False)
    from app.core.config import get_settings

    get_settings.cache_clear()
    settings = get_settings()
    assert settings.ops_status_dir == "/dumps"
    assert settings.ops_freshness_seconds == 172800


def test_manifest_declares_the_route_admin_only() -> None:
    """The authz-matrix gate input must declare this route admin-only (P9-05 acceptance)."""
    manifest_path = Path(__file__).resolve().parent / "authz_manifest.json"
    manifest: dict[str, dict[str, str]] = json.loads(manifest_path.read_text())  # type: ignore[type-arg]
    entry = manifest.get(f"GET {ROUTE}")
    assert entry is not None, "authz manifest must declare the ops backup-status route"
    assert entry == {
        "admin": "allowed",
        "analyst": "deny_403",
        "reader": "deny_403",
        "unauth": "deny_401",
    }


def test_no_dict_leaks_across_the_boundary() -> None:
    """The response models must be real pydantic contracts (api-development skill)."""
    from app.schemas.ops import BackupLegStatus, BackupStatusResponse

    leg = BackupLegStatus(state="ok")
    assert leg.ts is None and leg.detail is None
    body = BackupStatusResponse(
        drill=leg,
        copy_leg=BackupLegStatus(state="not-running"),
        generated_at=datetime.now(UTC),
    )
    # The WIRE contract is the PM-mandated shape — JSON keys drill/copy/generated_at
    # (the copy leg serialises under its alias; the Python attribute is copy_leg).
    dumped: dict[str, Any] = json.loads(body.model_dump_json(by_alias=True))
    assert set(dumped) == {"drill", "copy", "generated_at"}
