"""Management CLI: `python -m app.cli <command>`.

seed-users — creates one demo user per role (admin/analyst/reader) with generated passwords
printed once to stdout. Refuses to run under production config (demo credentials in prod
would be a vulnerability).

create-user — hardened PRODUCTION provisioning path (P9-06). Creates a single account
(email / role / TLP clearance) via the existing auth service (argon2 hashing, parameterised
SQL — no new hashing code). Password handling: NEVER accepted as a CLI argument
(process-listing leak). Provide it via the CTI_CREATE_USER_PASSWORD environment variable
(scripted use) or the interactive getpass prompt with confirmation (default). The plaintext
is never logged or printed. Every creation is audited (action 'user.created'); audit_log's
actor column is a nullable uuid FK, so the non-request actor identity is recorded honestly
as details.actor = 'cli:<os-user>' with actor_user_id NULL — no fake actor id (design point
in the P9-06 brief; no schema migration was required).

Exit codes: 0 success · 2 validation/usage error · 3 user already exists · 4 user created
but the audit row failed (investigate — the account exists).
"""

from __future__ import annotations

import argparse
import asyncio
import getpass
import os
import secrets
import sys

from pydantic import EmailStr, TypeAdapter, ValidationError
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import create_async_engine

#: user_role enum (migration 0001_auth) — the app's only role vocabulary.
VALID_ROLES: tuple[str, ...] = ("admin", "analyst", "reader")

#: The login boundary's own type (schemas/auth.py LoginRequest.email) — provisioning parity
#: (F-06-01, QA review 14): the CLI must never accept an account that could never log in.
_EMAIL_ADAPTER = TypeAdapter(EmailStr)

#: Scripted-use password source. Never a CLI argument (process-listing leak).
PASSWORD_ENV_VAR = "CTI_CREATE_USER_PASSWORD"  # nosec B105 — env-var NAME, not a credential

# Mirrors LoginRequest (min_length=8, max_length=256): a shorter password could never log in.
MIN_PASSWORD_LEN = 8
MAX_PASSWORD_LEN = 256
MAX_EMAIL_LEN = 254

EXIT_OK = 0
EXIT_USAGE = 2
EXIT_EXISTS = 3
EXIT_AUDIT_FAILED = 4


class CliUsageError(RuntimeError):
    """Invalid CLI input — mapped to exit 2 with a clear message, no partial state."""


def _tlp_clearances() -> tuple[str, ...]:
    """The app's canonical TLP vocabulary (app/core/tlp.py), taken from its source of truth.

    Note: rank() upper-cases its input (lenient for filtering); provisioning must match the
    case-sensitive Postgres enum exactly, so we compare against the raw mapping keys.
    """
    from app.core.tlp import _RANK

    return tuple(_RANK)


def validate_provision_inputs(email: str, role: str, clearance: str, password: str) -> None:
    """Reject invalid input BEFORE any DB write. Raises CliUsageError with a clear message."""
    if not email:
        raise CliUsageError("--email is required")
    if len(email) > MAX_EMAIL_LEN or any(ch.isspace() for ch in email):
        raise CliUsageError(f"invalid email {email!r}: empty, too long, or contains whitespace")
    local, sep, domain = email.partition("@")
    if not sep or not local or not domain or "@" in domain:
        raise CliUsageError(f"invalid email {email!r}: expected exactly one '@'")
    # F-06-01 (QA review 14): the login boundary is the authority. The manual checks above
    # are cheap clear-message pre-filters; this guarantees the contract "whatever the CLI
    # accepts, /auth/login accepts" — no inert accounts from the provisioning path.
    try:
        _EMAIL_ADAPTER.validate_python(email)
    except ValidationError:
        raise CliUsageError(
            f"invalid email {email!r}: rejected by the login boundary (EmailStr) — "
            "the account could never log in"
        ) from None
    if not role:
        raise CliUsageError("--role is required")
    if role not in VALID_ROLES:
        raise CliUsageError(
            f"invalid role {role!r}; must be one of: {', '.join(VALID_ROLES)}"
        )
    if clearance not in _tlp_clearances():
        raise CliUsageError(
            f"invalid TLP clearance {clearance!r}; must be one of: "
            f"{', '.join(_tlp_clearances())}"
        )
    if not MIN_PASSWORD_LEN <= len(password) <= MAX_PASSWORD_LEN:
        raise CliUsageError(
            f"password must be {MIN_PASSWORD_LEN}-{MAX_PASSWORD_LEN} characters "
            "(login enforces the same minimum)"
        )


def resolve_password() -> str:
    """Password source resolution: env var (scripted) → interactive getpass (default).

    Refuses with a clear error when neither source is available (no TTY and no env var) —
    never hangs, never guesses. Confirmation is required on the interactive path to catch
    typos before an account exists.
    """
    from_env = os.environ.get(PASSWORD_ENV_VAR)
    if from_env:
        return from_env
    if not sys.stdin.isatty():
        raise CliUsageError(
            "no password source: set "
            f"{PASSWORD_ENV_VAR} for scripted use, or run with an interactive terminal"
        )
    first = getpass.getpass("Password: ")
    if not first:
        raise CliUsageError("empty password")
    second = getpass.getpass("Repeat password: ")
    if first != second:
        raise CliUsageError("passwords do not match")
    return first


def _os_user() -> str:
    """Best-effort identity of the operator running this CLI, for the audit actor label."""
    for var in ("USER", "USERNAME", "LOGNAME"):
        value = os.environ.get(var)
        if value:
            return value
    try:
        return getpass.getuser()
    except KeyError:
        return "unknown"


async def _create_user_impl(
    database_url: str, email: str, role: str, clearance: str, password: str
) -> int:
    from app.services.auth_service import audit, create_user, get_user_by_email

    email = email.strip().lower()  # the service lower-cases; check + display the normalised form
    engine_obj = create_async_engine(database_url)
    try:
        if await get_user_by_email(engine_obj, email) is not None:
            print(f"error: user {email} already exists — refusing to overwrite", file=sys.stderr)
            return EXIT_EXISTS
        try:
            user_id = await create_user(engine_obj, email, password, role=role,
                                               clearance=clearance)
        except IntegrityError:
            # Unique constraint is the backstop for a concurrent creation race.
            print(f"error: user {email} already exists — refusing to overwrite", file=sys.stderr)
            return EXIT_EXISTS

        # Audit traceability: actor_user_id is a nullable uuid FK (migration 0002) — a CLI
        # actor is not a user, so we do NOT fake one. The operator identity lives in
        # details.actor as 'cli:<os-user>'; action+details keep the row queryable via the
        # (action, created_at) index.
        try:
            await audit(
                engine_obj, "user.created", actor_user_id=None,
                target_type="user", target_id=user_id,
                details={"actor": f"cli:{_os_user()}", "email": email, "role": role,
                         "clearance": clearance},
            )
        except Exception:
            print(
                f"error: user {email} was created but the audit row FAILED — investigate "
                "before relying on this account (traceability gap)",
                file=sys.stderr,
            )
            return EXIT_AUDIT_FAILED

        print(f"created user {email} role={role} clearance={clearance} id={user_id}")
        return EXIT_OK
    finally:
        await engine_obj.dispose()


async def _seed_users(database_url: str) -> int:
    from app.services.auth_service import create_user

    # SEED_PASSWORD (dev/e2e only): deterministic password for all seeded users; never printed.
    env_password = os.environ.get("SEED_PASSWORD") or None

    engine_obj = create_async_engine(database_url)
    created = 0
    try:
        for role, clearance in (("admin", "GREEN"), ("analyst", "AMBER"), ("reader", "CLEAR")):
            email = f"seed-{role}@acme.example"
            password = env_password or secrets.token_urlsafe(18) + "-Aa1"
            async with engine_obj.begin() as conn:
                exists = (await conn.execute(
                    text("SELECT 1 FROM users WHERE email = :e"), {"e": email}
                )).first()
            if exists:
                print(f"{email}: exists, skipped")
                continue
            await create_user(engine_obj, email, password, role=role, clearance=clearance)
            if env_password:
                print(f"{email} role={role} clearance={clearance} password=from SEED_PASSWORD env")
            else:
                print(f"{email} role={role} clearance={clearance} password={password}")
            created += 1
    finally:
        await engine_obj.dispose()
    return created


def _seed_users_command() -> int:
    if os.environ.get("ENVIRONMENT", "local") == "production":
        print("refusing to seed demo users under production config", file=sys.stderr)
        return EXIT_USAGE

    database_url = os.environ.get("DATABASE_URL")
    if not database_url:
        from app.core.config import ConfigurationError, get_settings

        try:
            database_url = get_settings().database_url
        except ConfigurationError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return EXIT_USAGE
    asyncio.run(_seed_users(database_url))
    return EXIT_OK


def _create_user_command(args: argparse.Namespace) -> int:
    try:
        password = resolve_password()
    except CliUsageError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_USAGE
    try:
        validate_provision_inputs(
            args.email or "", args.role or "", args.clearance or "", password
        )
    except CliUsageError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_USAGE

    database_url = os.environ.get("DATABASE_URL")
    if not database_url:
        from app.core.config import ConfigurationError, get_settings

        try:
            database_url = get_settings().database_url
        except ConfigurationError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return EXIT_USAGE

    return asyncio.run(
        _create_user_impl(database_url, args.email or "", args.role or "",
                          args.clearance or "", password)
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="app.cli",
        description=(
            "create-user provisions a single account under ANY environment including "
            "production. The password is never a CLI argument: set "
            f"{PASSWORD_ENV_VAR} (scripted) or use the interactive prompt (default, with "
            "confirmation). Exit codes: 0 ok, 2 validation/usage, 3 user exists, "
            "4 created but audit failed."
        ),
    )
    parser.add_argument("command", choices=["seed-users", "create-user"])
    parser.add_argument("--email", help="create-user: account email (required)")
    parser.add_argument("--role", choices=VALID_ROLES, help="create-user: role (required)")
    parser.add_argument(
        "--clearance",
        default="CLEAR",
        help=f"create-user: TLP clearance (default CLEAR); one of {', '.join(_tlp_clearances())}",
    )
    args = parser.parse_args(argv)  # validates command choice

    if args.command == "seed-users":
        return _seed_users_command()
    return _create_user_command(args)


if __name__ == "__main__":
    raise SystemExit(main())
