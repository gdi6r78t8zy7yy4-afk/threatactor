"""P8-05 (KI-010): no committed dev/E2E password defaults in any tracked file.

Patterns are built from fragments so THIS file does not contain the literals it hunts.
Unit tier — pure git + filesystem, no DB/redis.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]

# Fragments joined at match time; never a contiguous literal in any tracked file.
FORBIDDEN: dict[str, tuple[str, ...]] = {
    "dev demo seeder default": ("Demo", "-Only-", "Pw1!"),
    "e2e smoke fallback": ("E2e", "-Sm0ke-Passw0rd", "!"),
}


def _tracked_text_files() -> list[Path]:
    out = subprocess.run(  # noqa: S603 - fixed argv, no shell
        ["git", "ls-files", "-z"],  # noqa: S607
        cwd=REPO_ROOT,
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    files = []
    for rel in out.split("\0"):
        if not rel:
            continue
        p = REPO_ROOT / rel
        try:
            if p.is_file() and p.stat().st_size < 2_000_000:
                files.append(p)
        except OSError:  # dangling symlink etc.
            continue
    return files


def test_no_committed_password_literals_in_tracked_files() -> None:
    offenders: list[str] = []
    for path in _tracked_text_files():
        try:
            content = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):  # binary or unreadable — not a source literal
            continue
        for label, fragments in FORBIDDEN.items():
            needle = "".join(fragments)
            if needle in content:
                offenders.append(f"{path.relative_to(REPO_ROOT)} [{label}]")
    assert not offenders, "committed password literals found:\n" + "\n".join(offenders)
