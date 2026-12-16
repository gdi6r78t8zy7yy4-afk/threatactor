"""P9-06: hardened production user-provisioning CLI (`python -m app.cli create-user`).

Two tiers:
* unit — input-validation matrix (bad role / bad clearance / missing password source /
  short password / bad email). No DB: validation must run BEFORE any engine is created.
* integration — all three roles created via the CLI under ENVIRONMENT=production against a
  real migrated DB, each login-verified through the API (httpx ASGI client), audit rows
  asserted per the design point (actor_user_id NULL + details.actor='cli:<os-user>' — the
  audit_log schema has a nullable uuid FK, no text-actor column; no migration was added),
  existing-user refusal, no-partial-state on bad role, and the dev seeder still refusing
  production.

Password handling under test: NEVER a CLI argument; env var CTI_CREATE_USER_PASSWORD for
scripted use, interactive getpass otherwise; the plaintext must never appear in stdout.
"""

from __future__ import annotations

import os
import subprocess
import sys
from collections.abc import Iterator
from typing import Any

import asyncpg
import pytest
from asgi_lifespan import LifespanManager
from db_utils import BACKEND_ROOT, dsn, env_file_value, fresh_database, pg_params
from httpx import ASGITransport, AsyncClient

TEST_DB = "threatactors_create_user_test"
REDIS_DB = 21  # per-module index (in use: 10-15, 17-20); 32 dbs per the test overlay

CLI_PASSWORD = "Pr0vision!-Pw9"

PG_DSN = dsn(TEST_DB)
REDIS_URL = (
    f"redis://:{env_file_value('REDIS_PASSWORD')}@127.0.0.1:"
    f"{env_file_value('REDIS_PORT')}/{REDIS_DB}"
)
JWT_SECRET = "test-secret-p9-06-" + "y" * 32

ROLES = (("admin", "GREEN"), ("analyst", "AMBER"), ("reader", "CLEAR"))


def _subprocess_env(database_url: str, password: str | None) -> dict[str, str]:
    """Deliberately MINIMAL env: proves create-user needs nothing beyond DB connectivity
    (no REDIS_URL / JWT_SECRET / dev .env). USER is pinned so the audit actor is
    deterministic. password=None omits CTI_CREATE_USER_PASSWORD (missing-source probe)."""
    env = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": os.environ.get("HOME", ""),
        "USER": "cu-test-operator",
        "DATABASE_URL": database_url,
        "ENVIRONMENT": "production",
    }
    if password is not None:
        env["CTI_CREATE_USER_PASSWORD"] = password
    return env


def _run_cli(args: list[str], env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "app.cli", *args],
        cwd=BACKEND_ROOT, env=env, capture_output=True, text=True, timeout=120,
    )


def _create(
    email: str, role: str, clearance: str, env: dict[str, str]
) -> subprocess.CompletedProcess[str]:
    return _run_cli(
        ["create-user", "--email", email, "--role", role, "--clearance", clearance], env
    )


async def _sql(*stmts: str) -> list[asyncpg.Record]:  # type: ignore[type-arg]
    async def run() -> list[asyncpg.Record]:
        conn = await asyncpg.connect(**pg_params(TEST_DB))  # type: ignore[arg-type]
        try:
            out: list[asyncpg.Record] = []
            for stmt in stmts:
                out = await conn.fetch(stmt)
            return out
        finally:
            await conn.close()

    return await run()


# --------------------------------------------------------------------------- unit tier


class TestValidationMatrix:
    """Validation must reject before any DB write; no partial state possible."""

    def test_valid_inputs_pass(self) -> None:
        from app import cli

        for role in ("admin", "analyst", "reader"):
            for clearance in ("CLEAR", "GREEN", "AMBER", "RED"):  # app's own TLP vocabulary
                cli.validate_provision_inputs("u@example.com", role, clearance, "LongEnough1!")

    def test_bad_role_rejected(self) -> None:
        from app import cli

        with pytest.raises(cli.CliUsageError):
            cli.validate_provision_inputs("u@example.com", "wizard", "CLEAR", "LongEnough1!")

    @pytest.mark.parametrize("clearance", ["PINK", "clear", "RED ", "TOPSECRET", ""])
    def test_bad_clearance_rejected(self, clearance: str) -> None:
        from app import cli

        with pytest.raises(cli.CliUsageError):
            cli.validate_provision_inputs("u@example.com", "admin", clearance, "LongEnough1!")

    @pytest.mark.parametrize(
        "email", ["", "no-at-sign", "two@@at.com", "spaces in@example.com", "a" * 250 + "@x.com"]
    )
    def test_bad_email_rejected(self, email: str) -> None:
        from app import cli

        with pytest.raises(cli.CliUsageError):
            cli.validate_provision_inputs(email, "admin", "CLEAR", "LongEnough1!")

    # --- F-06-01 (QA review 14): CLI email validation must not be LOOSER than the login
    # boundary (LoginRequest.email is pydantic EmailStr) — an account the CLI creates that
    # the login boundary rejects could never log in (inert account). QA reproduced these
    # nine as accepted by the hand-rolled CLI check and rejected by EmailStr.
    DIVERGENT_EMAILS = [
        "a@b",
        "user@example..com",
        "user@localhost",
        "user@exa\u200bmple.com",  # zero-width space — isspace() is False
        "user@-bad.com",
        "user@bad-.com",
        ".user@e.com",
        "user.@e.com",
        "user@e.com.",
    ]

    @pytest.mark.parametrize("email", DIVERGENT_EMAILS)
    def test_login_boundary_divergent_emails_rejected(self, email: str) -> None:
        from app import cli

        with pytest.raises(cli.CliUsageError):
            cli.validate_provision_inputs(email, "admin", "CLEAR", "LongEnough1!")

    @pytest.mark.parametrize(
        "email", DIVERGENT_EMAILS + ["user@example.com", "USER@EXAMPLE.COM"]
    )
    def test_email_parity_with_login_boundary(self, email: str) -> None:
        """The contract: whatever the CLI accepts, the login boundary (EmailStr) accepts.

        The reverse (CLI stricter than login) is acceptable conservatism; the defect
        direction is an account that can never log in.
        """
        from pydantic import EmailStr, TypeAdapter, ValidationError

        from app import cli

        cli_accepted = True
        try:
            cli.validate_provision_inputs(email, "admin", "CLEAR", "LongEnough1!")
        except cli.CliUsageError:
            cli_accepted = False
        login_accepted = True
        try:
            TypeAdapter(EmailStr).validate_python(email)
        except ValidationError:
            login_accepted = False
        assert not (cli_accepted and not login_accepted), (
            f"CLI accepted {email!r} which the login boundary rejects — inert account"
        )

    @pytest.mark.parametrize("password", ["", "short1!"])  # login requires >= 8 (LoginRequest)
    def test_short_password_rejected(self, password: str) -> None:
        from app import cli

        with pytest.raises(cli.CliUsageError):
            cli.validate_provision_inputs("u@example.com", "admin", "CLEAR", password)

    def test_missing_password_source_refused_without_tty(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """No env var AND no interactive terminal → clear error, never a hang or a guess."""
        from app import cli

        monkeypatch.delenv("CTI_CREATE_USER_PASSWORD", raising=False)
        monkeypatch.setattr(sys.stdin, "isatty", lambda: False)
        with pytest.raises(cli.CliUsageError):
            cli.resolve_password()

    def test_password_env_var_is_used(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from app import cli

        monkeypatch.setenv("CTI_CREATE_USER_PASSWORD", "EnvPw-12345!")
        assert cli.resolve_password() == "EnvPw-12345!"

    def test_interactive_prompt_with_confirmation(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Default path: TTY present → getpass prompt + confirmation must agree."""
        import getpass

        from app import cli

        monkeypatch.delenv("CTI_CREATE_USER_PASSWORD", raising=False)
        monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
        answers = iter(["Interact1ve-Pw!", "Interact1ve-Pw!"])
        monkeypatch.setattr(getpass, "getpass", lambda prompt="": next(answers))
        assert cli.resolve_password() == "Interact1ve-Pw!"

    def test_interactive_prompt_mismatch_refused(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import getpass

        from app import cli

        monkeypatch.delenv("CTI_CREATE_USER_PASSWORD", raising=False)
        monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
        answers = iter(["Typo-Pw-12345!", "Typo-Pw-54321!"])
        monkeypatch.setattr(getpass, "getpass", lambda prompt="": next(answers))
        with pytest.raises(cli.CliUsageError):
            cli.resolve_password()

    def test_interactive_empty_password_refused(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import getpass

        from app import cli

        monkeypatch.delenv("CTI_CREATE_USER_PASSWORD", raising=False)
        monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
        monkeypatch.setattr(getpass, "getpass", lambda prompt="": "")
        with pytest.raises(cli.CliUsageError):
            cli.resolve_password()

    def test_cli_never_accepts_password_argument(self) -> None:
        """Process-listing leak guard: there must be no --password flag at all."""
        proc = _run_cli(
            ["create-user", "--help"],
            _subprocess_env("postgresql+asyncpg://x:x@127.0.0.1:1/x", None),
        )
        assert proc.returncode == 0, proc.stderr
        assert "--password" not in proc.stdout.lower()


# --------------------------------------------------------------------------- integration tier


@pytest.fixture(scope="module")
def cu_db() -> Iterator[str]:
    yield from fresh_database(TEST_DB)


@pytest.fixture
async def client(cu_db: str, monkeypatch: pytest.MonkeyPatch) -> AsyncClient:
    """In-process API client against the migrated test DB (test_auth.py idiom)."""
    monkeypatch.setenv("DATABASE_URL", PG_DSN)
    monkeypatch.setenv("REDIS_URL", REDIS_URL)
    monkeypatch.setenv("JWT_SECRET", JWT_SECRET)

    # Isolate the login rate limiter for this module.
    import redis as redis_sync

    r = redis_sync.from_url(REDIS_URL, decode_responses=True)
    try:
        for key in r.scan_iter("login:rl:*"):
            r.delete(key)
    finally:
        r.close()

    from app.main import create_app

    application = create_app()
    async with LifespanManager(application), AsyncClient(
        transport=ASGITransport(app=application, raise_app_exceptions=False),
        base_url="http://cu.test",
    ) as ac:
        yield ac


@pytest.mark.integration
class TestProvisioningProductionPath:
    async def test_all_three_roles_created_under_production(
        self, cu_db: str, client: AsyncClient
    ) -> None:
        env = _subprocess_env(PG_DSN, CLI_PASSWORD)  # ENVIRONMENT=production baked in
        for role, clearance in ROLES:
            email = f"prod-{role}@cu.example"
            proc = _create(email, role, clearance, env)
            assert proc.returncode == 0, proc.stderr
            assert CLI_PASSWORD not in proc.stdout, "password leaked to stdout!"
            assert email in proc.stdout

    async def test_created_users_can_log_in(self, cu_db: str, client: AsyncClient) -> None:
        # Self-contained: create (or tolerate already-created) then log in each role.
        env = _subprocess_env(PG_DSN, CLI_PASSWORD)
        for role, clearance in ROLES:
            email = f"prod-{role}@cu.example"
            _create(email, role, clearance, env)  # rc 3 (exists) is fine here
            resp = await client.post(
                "/api/v1/auth/login", json={"email": email, "password": CLI_PASSWORD}
            )
            assert resp.status_code == 200, f"{role} login failed: {resp.text}"
            body: dict[str, Any] = resp.json()
            assert body["role"] == role
            assert body["clearance_tlp"] == clearance
            assert body["email"] == email

    async def test_audit_rows_record_creation_with_cli_actor(self, cu_db: str) -> None:
        env = _subprocess_env(PG_DSN, CLI_PASSWORD)
        for role, clearance in ROLES:  # ensure all three exist regardless of test order
            _create(f"prod-{role}@cu.example", role, clearance, env)

        rows = await _sql(
            "SELECT u.email, a.actor_user_id, a.target_type, a.target_id,"
            " a.details::text AS details"
            " FROM audit_log a JOIN users u ON u.id = CAST(a.target_id AS uuid)"
            " WHERE a.action = 'user.created' AND u.email LIKE 'prod-%@cu.example'"
            " ORDER BY u.email"
        )
        assert len(rows) == 3, f"expected one audit row per created user, got {len(rows)}"
        by_email = {r["email"]: r for r in rows}
        assert set(by_email) == {f"prod-{role}@cu.example" for role, _ in ROLES}
        for email, r in by_email.items():
            # Design point: audit_log.actor_user_id is a nullable uuid FK — a CLI actor
            # cannot be one, and we must NOT fake a user id. The actor identity lives in
            # details.actor as 'cli:<os-user>' (pinned USER=cu-test-operator in the env).
            import json

            details: dict[str, Any] = json.loads(str(r["details"]))
            assert r["actor_user_id"] is None
            assert details["actor"] == "cli:cu-test-operator"
            assert details["email"] == email
            assert details["role"] in {"admin", "analyst", "reader"}
            assert r["target_type"] == "user"
            assert str(r["target_id"]) != ""

    async def test_existing_user_refused_no_duplicate(self, cu_db: str) -> None:
        # Unique email → order-independent: first create must win, second must be refused.
        env = _subprocess_env(PG_DSN, CLI_PASSWORD)
        first = _create("dup-admin@cu.example", "admin", "GREEN", env)
        assert first.returncode == 0, first.stderr
        again = _create("dup-admin@cu.example", "admin", "GREEN", env)
        # F-06-02 pin (green-on-arrival): the documented contract is exit 3, not merely non-zero.
        assert again.returncode == 3, "silent overwrite / duplicate accepted!"
        assert "exists" in (again.stdout + again.stderr).lower()

        rows = await _sql("SELECT count(*) AS n FROM users WHERE email = 'dup-admin@cu.example'")
        assert rows[0]["n"] == 1  # type: ignore[index]

    async def test_bad_role_leaves_no_partial_state(self, cu_db: str) -> None:
        env = _subprocess_env(PG_DSN, CLI_PASSWORD)
        proc = _create("ghost@cu.example", "wizard", "CLEAR", env)
        assert proc.returncode == 2

        rows = await _sql("SELECT count(*) AS n FROM users WHERE email = 'ghost@cu.example'")
        assert rows[0]["n"] == 0  # type: ignore[index]
        audits = await _sql(
            "SELECT count(*) AS n FROM audit_log WHERE action = 'user.created'"
            " AND details->>'email' = 'ghost@cu.example'"
        )
        assert audits[0]["n"] == 0  # type: ignore[index]

    async def test_dev_seeder_still_refuses_production(self, cu_db: str) -> None:
        """Existing behaviour + existing test (test_seed_demo) must stay green: the DEMO
        seeder never runs against production. create-user is the production path instead."""
        env = _subprocess_env(PG_DSN, CLI_PASSWORD)  # ENVIRONMENT=production
        proc = _run_cli(["seed-users"], env)
        assert proc.returncode == 2
        assert "production" in proc.stderr.lower()

    async def test_missing_password_source_cli_exits_nonzero(self, cu_db: str) -> None:
        env = _subprocess_env(PG_DSN, None)  # no CTI_CREATE_USER_PASSWORD
        proc = _run_cli(["create-user", "--email", "nopw@cu.example", "--role", "reader"], env)
        assert proc.returncode == 2
        assert "password" in (proc.stdout + proc.stderr).lower()
        rows = await _sql("SELECT count(*) AS n FROM users WHERE email = 'nopw@cu.example'")
        assert rows[0]["n"] == 0  # type: ignore[index]


class TestExitCodePins:
    """F-06-02 pin (green-on-arrival — the exit-4 path exists and is correct by reading;
    these tests pin the documented contract so it cannot silently change): user created
    but the audit insert failed → exit 4 + loud stderr traceability warning."""

    async def test_audit_failure_exits_4_with_warning(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        import uuid

        from app import cli

        async def _no_user(engine: object, email: str) -> None:
            return None

        async def _created(engine: object, email: str, password: str, role: str,
                           clearance: str) -> uuid.UUID:
            return uuid.uuid4()

        async def _audit_boom(*args: object, **kwargs: object) -> None:
            raise RuntimeError("audit insert exploded")

        # _create_user_impl imports these from the module at call time, so patching the
        # module attributes takes effect; the engine stays lazy — nothing dials the DB.
        monkeypatch.setattr("app.services.auth_service.get_user_by_email", _no_user)
        monkeypatch.setattr("app.services.auth_service.create_user", _created)
        monkeypatch.setattr("app.services.auth_service.audit", _audit_boom)

        rc = await cli._create_user_impl(
            "postgresql+asyncpg://x:y@127.0.0.1:1/nope",  # never dialed
            "u@example.com", "admin", "CLEAR", "LongEnough1!",
        )
        assert rc == 4
        err = capsys.readouterr().err
        assert "audit row FAILED" in err
        assert "traceability gap" in err
