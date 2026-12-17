"""P9-05 scripts/ops-status.sh — one-command ops summary verdict logic (unit tier).

No services required: the script's status-file reads, freshness math, verdict lines and
exit codes run REAL — fixture status files via the OPS_STATUS_DIR override, real `df`,
real `curl` against a local HTTP server (and a closed port for the unreachable case).

Honest stubbing note (P8-08 lesson — prefer real, justify stubs): the docker-dependent
infrastructure is stubbed with PATH shims, because the unit tier has no compose stack:
  * `docker`  — volume inspect / compose run / compose exec / compose ps / info, driven
                by STUB_* env vars the test sets;
  * `openssl` — cert fetch + -checkend verdict (no real TLS endpoint here);
  * `df`      — real df -P output FORMAT in both verdicts (low/high), because the real
                host disk genuinely varies (the dev machine had ~7% free on 2026-12-17 —
                real df correctly FAILed there in the live run; the live evidence for the
                real-df path is in the task report, not here).
What is stubbed is the INFRASTRUCTURE OUTPUT, never the script's logic: parsing, the
48h freshness window, WARN-vs-FAIL semantics and exit codes are all real. Live evidence
against the real dev stack (real redis heartbeat, real volume, real df) is the
RUNBOOK daily-check run recorded in the task report — the integration evidence lives
there, not here.

Pinned contract (acceptance): exit 0 = no FAIL (WARN for opt-in-absent signals never
fails); any FAIL ⇒ non-zero; every signal emits exactly one grep-able verdict line;
freshness window behaviour (default 48h + OPS_FRESHNESS_SECONDS override); missing-file
handling (WARN not-running, malformed FAIL).
"""

from __future__ import annotations

import os
import re
import socket
import subprocess
import threading
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT = REPO_ROOT / "scripts" / "ops-status.sh"
COMPOSE = REPO_ROOT / "docker-compose.yml"

SIGNALS = (
    "drill-status",
    "copy-status",
    # P9-07 (additive): the scheduled-ingestion leg — the worker's arq cron jobs write
    # last-ingest-status.json into the ingest-status volume; the script reads it with the
    # same freshness/anchored-ok discipline as the backup legs.
    "ingest-status",
    "disk-headroom",
    "cert-expiry",
    "worker-heartbeat",
    "healthz",
)
VERDICT_RE = re.compile(r"^(?P<signal>[a-z-]+) (?P<verdict>PASS|WARN|FAIL) (?P<detail>.*)$")
DRILL_FILE = "last-drill-status.json"
COPY_FILE = "last-copy-status.json"
INGEST_FILE = "last-ingest-status.json"


# --------------------------------------------------------------------------- stub harness


_DOCKER_STUB = """\
#!/bin/sh
# Test stub for docker (P9-05 ops-status.sh tests). Behaviour is driven by STUB_* env
# vars; anything unrecognised fails loudly so the script can never pass on a typo.
case "$1" in
  volume)
    if [ -n "${STUB_MOUNTPOINT:-}" ]; then echo "$STUB_MOUNTPOINT"; exit 0; fi
    exit 1
    ;;
  info)
    echo "${STUB_DOCKER_ROOT:-/nonexistent-stub-root}"
    exit 0
    ;;
  compose)
    shift
    skip=0
    sub=""
    for a in "$@"; do
      if [ "$skip" = 1 ]; then skip=0; continue; fi
      case "$a" in
        -f) skip=1 ;;
        run|exec|ps) sub="$a"; break ;;
      esac
    done
    case "$sub" in
      run)
        case "${STUB_RUN_MODE:-missing}" in
          missing) exit 42 ;;
          # 43 = the in-container read found a DIRECTORY where the file should be
          # (QA-17 F-05-04(1)) — a read error, never the benign absent case.
          dir) exit 43 ;;
          error) echo "stub-docker: compose run failed" >&2; exit 1 ;;
          *) printf '%s\\n' "${STUB_RUN_CONTENT:-}"; exit 0 ;;
        esac
        ;;
      exec)
        [ "${STUB_REDIS_DOWN:-0}" = 1 ] && exit 1
        printf '%s\\n' "${STUB_HEARTBEAT_TTL:--2}"
        exit 0
        ;;
      ps)
        [ "${STUB_EDGE_RUNNING:-0}" = 1 ] && echo "proxy"
        exit 0
        ;;
    esac
    ;;
esac
echo "stub-docker: unexpected invocation: $*" >&2
exit 1
"""

_OPENSSL_STUB = """\
#!/bin/sh
# Test stub for openssl (P9-05). STUB_CERT_MODE: absent (no cert served) | present
# (valid beyond the window) | expiring (fails -checkend).
case "$1" in
  s_client)
    [ "${STUB_CERT_MODE:-absent}" = absent ] && exit 1
    ;;
  x509)
    has_enddate=0
    has_checkend=0
    for a in "$@"; do
      [ "$a" = "-enddate" ] && has_enddate=1
      [ "$a" = "-checkend" ] && has_checkend=1
    done
    if [ "$has_checkend" = 1 ]; then
      [ "${STUB_CERT_MODE:-absent}" = expiring ] && exit 1
      exit 0
    fi
    if [ "$has_enddate" = 1 ]; then
      echo "notAfter=Dec 17 00:00:00 2099 GMT"
      exit 0
    fi
    ;;
esac
# printf -- : the PEM starts with dashes — without --, printf parses them as options.
printf -- '-----BEGIN CERTIFICATE-----\\nMIISTUB\\n-----END CERTIFICATE-----\\n'
"""

_DF_STUB = """\
#!/bin/sh
# Test stub for df — real df -P output FORMAT, both verdicts available:
#   STUB_DF_MODE=low   95% used ⇒ disk-headroom FAIL
#   STUB_DF_MODE=high  40% used ⇒ disk-headroom PASS (deterministic on any host —
#                      the real host disk genuinely varies, e.g. 7% free on the 2026-12-17
#                      dev machine, which the REAL df correctly FAILs in live runs)
# The script's parsing + threshold logic is real; only the infrastructure output is stubbed.
case "${STUB_DF_MODE:-}" in
  low)
    echo "Filesystem     1024-blocks     Used Available Capacity Mounted on"
    echo "stub-fs        100000000  95000000   5000000      95% /"
    ;;
  high)
    echo "Filesystem     1024-blocks     Used Available Capacity Mounted on"
    echo "stub-fs        100000000  40000000  60000000      40% /"
    ;;
  *)
    echo "stub-df: unexpected (tests must set STUB_DF_MODE=low|high)" >&2
    exit 1
    ;;
esac
"""


def _write_stub(bin_dir: Path, name: str, body: str) -> None:
    path = bin_dir / name
    path.write_text(body)
    path.chmod(0o755)


@pytest.fixture
def stub_bin(tmp_path: Path) -> Path:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    _write_stub(bin_dir, "docker", _DOCKER_STUB)
    return bin_dir


def _run(
    stub_bin: Path,
    status_dir: Path | None,
    *,
    openssl_stub: bool = False,
    env_extra: dict[str, str] | None = None,
    timeout: int = 90,
) -> subprocess.CompletedProcess[str]:
    """Run the REAL script with a minimal, explicit env (no ambient leakage).

    The df stub is always present (deterministic disk verdicts — see _DF_STUB); tests
    that do not set STUB_DF_MODE via _healthy_env would fail loudly inside the stub.
    """
    bin_dir = stub_bin
    _write_stub(bin_dir, "df", _DF_STUB)
    if openssl_stub:
        _write_stub(bin_dir, "openssl", _OPENSSL_STUB)
    env: dict[str, str] = {
        "PATH": f"{bin_dir}:{os.environ['PATH']}",
        "HOME": os.environ.get("HOME", "/tmp"),
        "LC_ALL": "C",
    }
    if status_dir is not None:
        env["OPS_STATUS_DIR"] = str(status_dir)
    if env_extra:
        env.update(env_extra)
    return subprocess.run(
        [str(SCRIPT)], env=env, capture_output=True, text=True, timeout=timeout, cwd=REPO_ROOT
    )


def _status_line(ok: bool, age_seconds: float, detail: str) -> str:
    # Byte-format of the producers (printf '{"ok": %s, "ts": "%s", "detail": "%s"}\n').
    ts = datetime.now(UTC) - timedelta(seconds=age_seconds)
    return '{{"ok": {}, "ts": "{}", "detail": "{}"}}\n'.format(
        "true" if ok else "false", ts.strftime("%Y-%m-%dT%H:%M:%SZ"), detail
    )


def _healthy_env(tmp_path: Path) -> dict[str, str]:
    """Env for a fully-healthy run (every signal PASS or opt-in WARN).

    STUB_DF_MODE=high pins a deterministic healthy disk verdict — the real host disk
    genuinely varies (the 2026-12-17 dev machine has ~7% free, which real df correctly
    FAILs in live runs; see the live evidence in the task report).
    """
    return {
        "STUB_DOCKER_ROOT": str(tmp_path),  # host-visible dir ⇒ disk target resolves
        "STUB_DF_MODE": "high",  # 40% used ⇒ disk-headroom PASS
        "STUB_HEARTBEAT_TTL": "882",  # worker heartbeat fresh
        # STUB_EDGE_RUNNING unset ⇒ edge absent ⇒ cert signal WARN (opt-in posture)
    }


# --------------------------------------------------------------------------- healthz server


class _HealthHandler(BaseHTTPRequestHandler):
    readyz_code = 200

    def do_GET(self) -> None:  # noqa: N802 — stdlib API
        code = self.readyz_code if self.path.endswith("/readyz") else 200
        self.send_response(code)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *args: object) -> None:  # silence
        pass


@pytest.fixture
def health_base() -> Iterator[str]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _HealthHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()
    server.server_close()


def _closed_port_base() -> str:
    """A port nothing listens on (bind-then-close): curl must fail to connect."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return f"http://127.0.0.1:{s.getsockname()[1]}"


def _verdicts(output: str) -> dict[str, str]:
    found: dict[str, str] = {}
    for line in output.splitlines():
        m = VERDICT_RE.match(line)
        if m:
            found[m["signal"]] = m["verdict"]
    return found


# --------------------------------------------------------------------------- contract tests


def test_script_present_executable_posix_sh() -> None:
    assert SCRIPT.is_file(), "scripts/ops-status.sh must exist (P9-05 deliverable)"
    assert os.access(SCRIPT, os.X_OK), "scripts/ops-status.sh must be executable"
    assert SCRIPT.read_text().startswith("#!/bin/sh"), "POSIX sh, matching the other scripts"


def test_all_healthy_exits_zero(
    stub_bin: Path, tmp_path: Path, health_base: str
) -> None:
    status_dir = tmp_path / "status"
    status_dir.mkdir()
    (status_dir / DRILL_FILE).write_text(_status_line(True, 60, "capture verified"))
    (status_dir / COPY_FILE).write_text(_status_line(True, 120, "copy is up to date"))

    proc = _run(
        stub_bin,
        status_dir,
        env_extra={**_healthy_env(tmp_path), "OPS_API_BASE": health_base},
    )

    assert proc.returncode == 0, proc.stdout + proc.stderr
    verdicts = _verdicts(proc.stdout)
    assert verdicts["drill-status"] == "PASS"
    assert verdicts["copy-status"] == "PASS"
    assert verdicts["disk-headroom"] == "PASS"
    assert verdicts["worker-heartbeat"] == "PASS"
    assert verdicts["healthz"] == "PASS"
    # Edge absent on a dev stack ⇒ WARN, never FAIL (opt-in posture).
    assert verdicts["cert-expiry"] == "WARN"
    # No verdict line is a FAIL (the summary's "0 FAIL" text is not a verdict).
    assert all(v != "FAIL" for v in verdicts.values())
    assert "0 FAIL" in proc.stdout


def test_missing_status_files_warn_and_still_exit_zero(
    stub_bin: Path, tmp_path: Path, health_base: str
) -> None:
    status_dir = tmp_path / "status"
    status_dir.mkdir()  # empty: neither opt-in profile ran

    proc = _run(
        stub_bin,
        status_dir,
        env_extra={**_healthy_env(tmp_path), "OPS_API_BASE": health_base},
    )

    assert proc.returncode == 0, (
        f"opt-in-absent signals must NOT fail the run (dev stack is healthy-by-posture):\n"
        f"{proc.stdout}{proc.stderr}"
    )
    verdicts = _verdicts(proc.stdout)
    assert verdicts["drill-status"] == "WARN"
    assert verdicts["copy-status"] == "WARN"
    assert "not running" in proc.stdout.lower()


def test_drill_ok_false_is_fail_with_detail(
    stub_bin: Path, tmp_path: Path, health_base: str
) -> None:
    status_dir = tmp_path / "status"
    status_dir.mkdir()
    (status_dir / DRILL_FILE).write_text(
        _status_line(False, 30, "drill failed for x.dump - restore not proven")
    )
    (status_dir / COPY_FILE).write_text(_status_line(True, 60, "up to date"))

    proc = _run(
        stub_bin,
        status_dir,
        env_extra={**_healthy_env(tmp_path), "OPS_API_BASE": health_base},
    )

    assert proc.returncode == 1, proc.stdout + proc.stderr
    verdicts = _verdicts(proc.stdout)
    assert verdicts["drill-status"] == "FAIL"
    assert "restore not proven" in proc.stdout  # producer detail surfaces
    assert verdicts["copy-status"] == "PASS"  # legs are independent


def test_copy_stale_beyond_default_window_is_fail(
    stub_bin: Path, tmp_path: Path, health_base: str
) -> None:
    status_dir = tmp_path / "status"
    status_dir.mkdir()
    (status_dir / DRILL_FILE).write_text(_status_line(True, 60, "capture verified"))
    # 72h old with the default 48h window (172800s — RUNBOOK hook convention).
    (status_dir / COPY_FILE).write_text(_status_line(True, 72 * 3600, "copy is up to date"))

    proc = _run(
        stub_bin,
        status_dir,
        env_extra={**_healthy_env(tmp_path), "OPS_API_BASE": health_base},
    )

    assert proc.returncode == 1, proc.stdout + proc.stderr
    verdicts = _verdicts(proc.stdout)
    assert verdicts["copy-status"] == "FAIL"
    assert "stale" in proc.stdout.lower()
    assert verdicts["drill-status"] == "PASS"


def test_freshness_window_env_override(
    stub_bin: Path, tmp_path: Path, health_base: str
) -> None:
    # OPS_FRESHNESS_SECONDS is the shared knob (same name/default as the api endpoint's
    # setting — RUNBOOK "tune to 2× your interval"). 120s window: 300s old ⇒ stale,
    # 60s old ⇒ fresh.
    status_dir = tmp_path / "status"
    status_dir.mkdir()
    env = {**_healthy_env(tmp_path), "OPS_API_BASE": health_base, "OPS_FRESHNESS_SECONDS": "120"}

    (status_dir / DRILL_FILE).write_text(_status_line(True, 300, "capture verified"))
    (status_dir / COPY_FILE).write_text(_status_line(True, 60, "up to date"))
    proc = _run(stub_bin, status_dir, env_extra=env)
    assert proc.returncode == 1, proc.stdout + proc.stderr
    assert _verdicts(proc.stdout)["drill-status"] == "FAIL"
    assert "stale" in proc.stdout.lower()

    (status_dir / DRILL_FILE).write_text(_status_line(True, 60, "capture verified"))
    proc = _run(stub_bin, status_dir, env_extra=env)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert _verdicts(proc.stdout)["drill-status"] == "PASS"


def test_malformed_status_file_is_fail_not_crash(
    stub_bin: Path, tmp_path: Path, health_base: str
) -> None:
    status_dir = tmp_path / "status"
    status_dir.mkdir()
    (status_dir / DRILL_FILE).write_text("not json at all")
    (status_dir / COPY_FILE).write_text("")  # empty file: also malformed, also FAIL

    proc = _run(
        stub_bin,
        status_dir,
        env_extra={**_healthy_env(tmp_path), "OPS_API_BASE": health_base},
    )

    # A malformed file must FAIL loudly but the script must still complete ALL signals.
    assert proc.returncode == 1, proc.stdout + proc.stderr
    verdicts = _verdicts(proc.stdout)
    assert verdicts["drill-status"] == "FAIL"
    assert verdicts["copy-status"] == "FAIL"
    assert len(verdicts) == len(SIGNALS), f"all seven signals must still report: {verdicts}"


def test_low_disk_is_fail(
    stub_bin: Path, tmp_path: Path, health_base: str
) -> None:
    status_dir = tmp_path / "status"
    status_dir.mkdir()
    (status_dir / DRILL_FILE).write_text(_status_line(True, 60, "ok"))
    (status_dir / COPY_FILE).write_text(_status_line(True, 60, "ok"))

    proc = _run(
        stub_bin,
        status_dir,
        env_extra={
            **_healthy_env(tmp_path),
            "OPS_API_BASE": health_base,
            "STUB_DF_MODE": "low",  # override the healthy default: 95% used ⇒ FAIL
            "OPS_DISK_MIN_FREE_PCT": "10",
        },
    )

    assert proc.returncode == 1, proc.stdout + proc.stderr
    verdicts = _verdicts(proc.stdout)
    assert verdicts["disk-headroom"] == "FAIL"
    assert "95%" in proc.stdout or "5%" in proc.stdout  # the injected numbers surface


def test_cert_expiring_soon_is_fail(
    stub_bin: Path, tmp_path: Path, health_base: str
) -> None:
    status_dir = tmp_path / "status"
    status_dir.mkdir()
    (status_dir / DRILL_FILE).write_text(_status_line(True, 60, "ok"))
    (status_dir / COPY_FILE).write_text(_status_line(True, 60, "ok"))

    proc = _run(
        stub_bin,
        status_dir,
        openssl_stub=True,
        env_extra={
            **_healthy_env(tmp_path),
            "OPS_API_BASE": health_base,
            "STUB_EDGE_RUNNING": "1",
            "STUB_CERT_MODE": "expiring",
            "OPS_CERT_MIN_DAYS": "14",
        },
    )

    assert proc.returncode == 1, proc.stdout + proc.stderr
    assert _verdicts(proc.stdout)["cert-expiry"] == "FAIL"


def test_cert_valid_is_pass_when_edge_running(
    stub_bin: Path, tmp_path: Path, health_base: str
) -> None:
    status_dir = tmp_path / "status"
    status_dir.mkdir()
    (status_dir / DRILL_FILE).write_text(_status_line(True, 60, "ok"))
    (status_dir / COPY_FILE).write_text(_status_line(True, 60, "ok"))

    proc = _run(
        stub_bin,
        status_dir,
        openssl_stub=True,
        env_extra={
            **_healthy_env(tmp_path),
            "OPS_API_BASE": health_base,
            "STUB_EDGE_RUNNING": "1",
            "STUB_CERT_MODE": "present",
        },
    )

    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert _verdicts(proc.stdout)["cert-expiry"] == "PASS"


def test_missing_heartbeat_is_fail(
    stub_bin: Path, tmp_path: Path, health_base: str
) -> None:
    status_dir = tmp_path / "status"
    status_dir.mkdir()
    (status_dir / DRILL_FILE).write_text(_status_line(True, 60, "ok"))
    (status_dir / COPY_FILE).write_text(_status_line(True, 60, "ok"))

    proc = _run(
        stub_bin,
        status_dir,
        env_extra={
            **_healthy_env(tmp_path),
            "OPS_API_BASE": health_base,
            "STUB_HEARTBEAT_TTL": "-2",  # arq:queue:health-check absent ⇒ worker dead
        },
    )

    assert proc.returncode == 1, proc.stdout + proc.stderr
    verdicts = _verdicts(proc.stdout)
    assert verdicts["worker-heartbeat"] == "FAIL"
    assert "arq:queue:health-check" in proc.stdout  # names the real key (P9-05 probe)


def test_redis_down_is_fail_for_heartbeat(
    stub_bin: Path, tmp_path: Path, health_base: str
) -> None:
    status_dir = tmp_path / "status"
    status_dir.mkdir()
    (status_dir / DRILL_FILE).write_text(_status_line(True, 60, "ok"))
    (status_dir / COPY_FILE).write_text(_status_line(True, 60, "ok"))

    proc = _run(
        stub_bin,
        status_dir,
        env_extra={
            **_healthy_env(tmp_path),
            "OPS_API_BASE": health_base,
            "STUB_REDIS_DOWN": "1",
        },
    )

    assert proc.returncode == 1, proc.stdout + proc.stderr
    assert _verdicts(proc.stdout)["worker-heartbeat"] == "FAIL"


def test_api_unreachable_is_fail(
    stub_bin: Path, tmp_path: Path
) -> None:
    status_dir = tmp_path / "status"
    status_dir.mkdir()
    (status_dir / DRILL_FILE).write_text(_status_line(True, 60, "ok"))
    (status_dir / COPY_FILE).write_text(_status_line(True, 60, "ok"))

    proc = _run(
        stub_bin,
        status_dir,
        env_extra={**_healthy_env(tmp_path), "OPS_API_BASE": _closed_port_base()},
    )

    assert proc.returncode == 1, proc.stdout + proc.stderr
    assert _verdicts(proc.stdout)["healthz"] == "FAIL"


def test_readyz_503_is_fail(
    stub_bin: Path, tmp_path: Path
) -> None:
    status_dir = tmp_path / "status"
    status_dir.mkdir()
    (status_dir / DRILL_FILE).write_text(_status_line(True, 60, "ok"))
    (status_dir / COPY_FILE).write_text(_status_line(True, 60, "ok"))

    server = ThreadingHTTPServer(("127.0.0.1", 0), _HealthHandler)
    _HealthHandler.readyz_code = 503
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        proc = _run(
            stub_bin,
            status_dir,
            env_extra={
                **_healthy_env(tmp_path),
                "OPS_API_BASE": f"http://127.0.0.1:{server.server_address[1]}",
            },
        )
    finally:
        _HealthHandler.readyz_code = 200
        server.shutdown()
        server.server_close()

    assert proc.returncode == 1, proc.stdout + proc.stderr
    verdicts = _verdicts(proc.stdout)
    assert verdicts["healthz"] == "FAIL"
    assert "503" in proc.stdout


def test_verdict_lines_are_greppable_and_summary_matches(
    stub_bin: Path, tmp_path: Path, health_base: str
) -> None:
    status_dir = tmp_path / "status"
    status_dir.mkdir()
    (status_dir / DRILL_FILE).write_text(_status_line(True, 60, "ok"))
    # copy file absent ⇒ WARN — the grep contract must hold for WARN too.

    proc = _run(
        stub_bin,
        status_dir,
        env_extra={**_healthy_env(tmp_path), "OPS_API_BASE": health_base},
    )
    out = proc.stdout
    verdicts = _verdicts(out)

    # Exactly one verdict line per signal, nothing else masquerading as one.
    assert set(verdicts) == set(SIGNALS), verdicts
    # The RUNBOOK daily-check / P9-08 grep contract: verdicts are findable by token.
    assert len(re.findall(r"^drill-status PASS ", out, re.M)) == 1
    assert len(re.findall(r"^copy-status WARN ", out, re.M)) == 1
    assert len(re.findall(r"^healthz PASS ", out, re.M)) == 1
    # Summary line present and its counts match the verdict lines.
    summary = [ln for ln in out.splitlines() if ln.startswith("summary:")]
    assert summary, f"summary line missing:\n{out}"
    n_pass = sum(1 for v in verdicts.values() if v == "PASS")
    n_warn = sum(1 for v in verdicts.values() if v == "WARN")
    n_fail = sum(1 for v in verdicts.values() if v == "FAIL")
    assert f"{n_pass} PASS" in summary[0]
    assert f"{n_warn} WARN" in summary[0]
    assert f"{n_fail} FAIL" in summary[0]
    # Exit-code semantics pinned both ways: no FAIL ⇒ 0 (WARN must not fail the run).
    assert proc.returncode == 0
    # And the FAIL-grep equivalence: a FAIL line exists ⟺ non-zero exit.
    fail_grep = subprocess.run(
        ["grep", "-q", " FAIL "], input=out, capture_output=True, text=True
    )
    assert (fail_grep.returncode == 0) == (proc.returncode != 0)


def test_status_file_read_via_compose_run_fallback(
    stub_bin: Path, tmp_path: Path, health_base: str
) -> None:
    # No OPS_STATUS_DIR and no host-readable mountpoint (macOS posture): the script must
    # fall back to the RUNBOOK drill-hook pattern (compose run backups cat). STUB_RUN_MODE
    # serves the file content; exit 42 from the stub means "file absent in container".
    (tmp_path / "vol").mkdir()
    env = {
        **_healthy_env(tmp_path),
        "OPS_API_BASE": health_base,
        "STUB_MOUNTPOINT": "/nonexistent-mac-style-mountpoint",
        "STUB_RUN_MODE": "ok",
        "STUB_RUN_CONTENT": _status_line(True, 60, "capture verified").rstrip("\n"),
    }
    # Both legs read the same stubbed content — pins that the fallback path is used at
    # all and its verdict logic is identical to the direct-read path.
    proc = _run(stub_bin, None, env_extra=env)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    verdicts = _verdicts(proc.stdout)
    assert verdicts["drill-status"] == "PASS"
    assert verdicts["copy-status"] == "PASS"

    # ...and the absent-file case through the fallback: exit 42 ⇒ WARN not-running.
    proc = _run(stub_bin, None, env_extra={**env, "STUB_RUN_MODE": "missing"})
    assert proc.returncode == 0, proc.stdout + proc.stderr
    verdicts = _verdicts(proc.stdout)
    assert verdicts["drill-status"] == "WARN"
    assert verdicts["copy-status"] == "WARN"


def test_status_file_read_error_via_compose_run_is_fail(
    stub_bin: Path, tmp_path: Path, health_base: str
) -> None:
    # A compose-run failure that is NOT "file absent" (docker problem) must FAIL loudly —
    # never masquerade as the benign opt-in-absent WARN.
    env = {
        **_healthy_env(tmp_path),
        "OPS_API_BASE": health_base,
        "STUB_MOUNTPOINT": "/nonexistent-mac-style-mountpoint",
        "STUB_RUN_MODE": "error",
    }
    proc = _run(stub_bin, None, env_extra=env)
    assert proc.returncode == 1, proc.stdout + proc.stderr
    verdicts = _verdicts(proc.stdout)
    assert verdicts["drill-status"] == "FAIL"
    assert verdicts["copy-status"] == "FAIL"


def test_default_window_is_48h_documented_convention(
    stub_bin: Path, tmp_path: Path, health_base: str
) -> None:
    # Pin the DEFAULT freshness window = 172800s (48h = 2× the daily interval — the
    # RUNBOOK hook convention the script must reuse, not reinvent). A ts just inside
    # 48h passes; just outside fails — no env override involved.
    status_dir = tmp_path / "status"
    status_dir.mkdir()
    env = {**_healthy_env(tmp_path), "OPS_API_BASE": health_base}

    (status_dir / DRILL_FILE).write_text(_status_line(True, 47 * 3600, "ok"))
    (status_dir / COPY_FILE).write_text(_status_line(True, 60, "ok"))
    proc = _run(stub_bin, status_dir, env_extra=env)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert _verdicts(proc.stdout)["drill-status"] == "PASS"

    (status_dir / DRILL_FILE).write_text(_status_line(True, 49 * 3600, "ok"))
    proc = _run(stub_bin, status_dir, env_extra=env)
    assert proc.returncode == 1, proc.stdout + proc.stderr
    assert _verdicts(proc.stdout)["drill-status"] == "FAIL"


# --------------------------------------------------------------------------- knob guards
# KI-021 discipline (QA review 17 F-05-01): every numeric knob must reject leading-zero
# values — bash/POSIX arithmetic parses them as OCTAL ("08"/"09" are fatal, "010"
# silently becomes 8). Before the fix OPS_DISK_MIN_FREE_PCT had NO such guard: the
# script DIED at the disk arithmetic after 2 of 6 signal lines (or silently changed the
# threshold). `0` is the exception for THIS knob — it is the legitimate "never fail the
# disk check" value and the guard must preserve it.


@pytest.mark.parametrize("bad_value", ["08", "09", "018", "010"])
def test_disk_knob_leading_zero_rejected_not_crash(
    stub_bin: Path,
    tmp_path: Path,
    health_base: str,
    bad_value: str,
) -> None:
    status_dir = tmp_path / "status"
    status_dir.mkdir()
    (status_dir / DRILL_FILE).write_text(_status_line(True, 60, "ok"))
    (status_dir / COPY_FILE).write_text(_status_line(True, 60, "ok"))

    proc = _run(
        stub_bin,
        status_dir,
        env_extra={
            **_healthy_env(tmp_path),
            "OPS_API_BASE": health_base,
            # 95% used ⇒ 5% free ⇒ FAILs below the DEFAULT threshold 10 — so the
            # fallback threshold is observable in the verdict, unlike a silent
            # octal misparse (e.g. 010→8) which would keep the same verdict here.
            "STUB_DF_MODE": "low",
            "OPS_DISK_MIN_FREE_PCT": bad_value,
        },
    )

    # The script must NOT die: all seven signal lines + the summary still report.
    verdicts = _verdicts(proc.stdout)
    assert len(verdicts) == len(SIGNALS), f"all seven signals must still report: {verdicts}"
    assert "summary:" in proc.stdout, f"summary line missing:\n{proc.stdout}"
    assert "value too great for base" not in proc.stderr, proc.stderr
    # Warning emitted + the documented default used (KI-021: warn loudly, fall back).
    assert "WARNING" in proc.stderr, proc.stderr
    assert bad_value in proc.stderr, f"the rejected value must be named: {proc.stderr}"
    # The DEFAULT (10) was used — the verdict message reports 10, never the typo'd
    # token (which is what a silent octal misparse would echo).
    assert verdicts["disk-headroom"] == "FAIL", proc.stdout  # 5% free < default 10
    assert "fails below 10% free" in proc.stdout, proc.stdout
    # SCOPED to the disk-headroom verdict line: a whole-stdout check collides with the
    # UTC hour inside the header timestamp ("08" during 08:xx UTC) — a daily-failing
    # false alarm found by the PM gate 2026-12-17; product behaviour was always correct,
    # the assertion was over-broad. The verdict line is what a silent octal misparse
    # would echo the typo'd token into ("fails below 010% free" pre-fix).
    disk_line = next(
        (ln for ln in proc.stdout.splitlines() if ln.startswith("disk-headroom")), ""
    )
    assert bad_value not in disk_line, proc.stdout
    # Exit semantics intact: one FAIL ⇒ 1.
    assert proc.returncode == 1, proc.stdout + proc.stderr


def test_disk_knob_zero_is_legitimate_never_fail(
    stub_bin: Path,
    tmp_path: Path,
    health_base: str,
) -> None:
    # QA-17 F-05-01 fix care: unlike the other knobs, `0` is a LEGITIMATE value here
    # ("never fail the disk check") — the leading-zero guard must not reject it.
    status_dir = tmp_path / "status"
    status_dir.mkdir()
    (status_dir / DRILL_FILE).write_text(_status_line(True, 60, "ok"))
    (status_dir / COPY_FILE).write_text(_status_line(True, 60, "ok"))

    proc = _run(
        stub_bin,
        status_dir,
        env_extra={
            **_healthy_env(tmp_path),
            "OPS_API_BASE": health_base,
            "STUB_DF_MODE": "low",  # 95% used — would FAIL under the default 10
            "OPS_DISK_MIN_FREE_PCT": "0",
        },
    )

    assert proc.returncode == 0, proc.stdout + proc.stderr
    verdicts = _verdicts(proc.stdout)
    assert verdicts["disk-headroom"] == "PASS", proc.stdout
    assert "OPS_DISK_MIN_FREE_PCT" not in proc.stderr, (
        f"the legitimate 0 must not warn: {proc.stderr}"
    )


# --------------------------------------------------------------------------- fail-open edges
# QA review 17 F-05-04: two tampered/corrupt-volume edges where the script must not
# diverge from the endpoint (which parses real JSON and gets both right):
#   (1) a DIRECTORY where a status file should be — a read error, never the benign
#       opt-in-absent WARN;
#   (2) a literal `"ok": true` token inside an ok=false file's detail — the state must
#       come from the ACTUAL top-level ok field, not a substring anywhere in the file.


def test_status_dir_directory_entry_is_fail_not_absent_warn(
    stub_bin: Path,
    tmp_path: Path,
    health_base: str,
) -> None:
    # F-05-04(1): a DIRECTORY named like a status file. The endpoint maps
    # IsADirectoryError to `failed`; the script must FAIL too — never WARN "absent".
    status_dir = tmp_path / "status"
    status_dir.mkdir()
    (status_dir / DRILL_FILE).mkdir()  # a directory where the file should be
    (status_dir / COPY_FILE).write_text(_status_line(True, 60, "ok"))

    proc = _run(
        stub_bin,
        status_dir,
        env_extra={**_healthy_env(tmp_path), "OPS_API_BASE": health_base},
    )

    assert proc.returncode == 1, proc.stdout + proc.stderr
    verdicts = _verdicts(proc.stdout)
    assert verdicts["drill-status"] == "FAIL", proc.stdout
    assert verdicts["copy-status"] == "PASS"  # legs independent


def test_compose_run_directory_entry_is_fail_not_absent_warn(
    stub_bin: Path,
    tmp_path: Path,
    health_base: str,
) -> None:
    # F-05-04(1) via the Docker Desktop read path: the one-off container read must
    # distinguish "directory where the file should be" from "genuinely absent"
    # (stub exit 43 = the directory signal; 42 = genuinely absent ⇒ WARN).
    env = {
        **_healthy_env(tmp_path),
        "OPS_API_BASE": health_base,
        "STUB_MOUNTPOINT": "/nonexistent-mac-style-mountpoint",
        "STUB_RUN_MODE": "dir",
    }
    proc = _run(stub_bin, None, env_extra=env)
    assert proc.returncode == 1, proc.stdout + proc.stderr
    verdicts = _verdicts(proc.stdout)
    assert verdicts["drill-status"] == "FAIL", proc.stdout
    assert verdicts["copy-status"] == "FAIL", proc.stdout


def test_compose_run_read_command_distinguishes_directory() -> None:
    # Source-level pin for the in-container command (the stub above cannot execute
    # it): the fallback read must exit 43 for a DIRECTORY — anything else stays
    # 42 (genuinely absent) / 0 (read). Same source-pin idiom as the redis-cli pin.
    source = SCRIPT.read_text()
    assert "elif [ -d /dumps/$name ]; then exit 43" in source, (
        "the compose-run fallback must distinguish a directory from an absent file"
    )


def test_fake_ok_token_inside_detail_does_not_mask_failed_leg(
    stub_bin: Path,
    tmp_path: Path,
    health_base: str,
) -> None:
    # F-05-04(2): a file whose detail carries the literal token `"ok": true` must
    # NOT flip the verdict — the state comes from the actual top-level ok field.
    # (Unreachable from producer output — json_safe strips quotes — but a
    # tampered/corrupt volume must not mask a failed leg.)
    status_dir = tmp_path / "status"
    status_dir.mkdir()
    fresh = (datetime.now(UTC) - timedelta(seconds=30)).strftime("%Y-%m-%dT%H:%M:%SZ")
    payload = (
        f'{{"ok": false, "ts": "{fresh}", "detail": '
        f'"tampered marker ok-true {{"ok": true}} inside"}}\n'
    )
    (status_dir / DRILL_FILE).write_text(payload)
    (status_dir / COPY_FILE).write_text(_status_line(True, 60, "ok"))

    proc = _run(
        stub_bin,
        status_dir,
        env_extra={**_healthy_env(tmp_path), "OPS_API_BASE": health_base},
    )

    assert proc.returncode == 1, proc.stdout + proc.stderr
    verdicts = _verdicts(proc.stdout)
    assert verdicts["drill-status"] == "FAIL", proc.stdout
    assert "last drill ok" not in proc.stdout, proc.stdout
    assert verdicts["copy-status"] == "PASS"


def test_script_does_not_leak_secrets_or_passwords(
    stub_bin: Path, tmp_path: Path, health_base: str
) -> None:
    # Security rule (AGENTS.md §6): the redis probe must never put the password on a
    # command line. The script talks to redis through the container's REDISCLI_AUTH
    # (compose env), so no password appears in its invocations. Pin: running with a
    # canary REDIS_PASSWORD in the env must never echo it.
    status_dir = tmp_path / "status"
    status_dir.mkdir()
    (status_dir / DRILL_FILE).write_text(_status_line(True, 60, "ok"))
    (status_dir / COPY_FILE).write_text(_status_line(True, 60, "ok"))

    canary = "CANARY-DO-NOT-LEAK-9f3a"
    proc = _run(
        stub_bin,
        status_dir,
        env_extra={
            **_healthy_env(tmp_path),
            "OPS_API_BASE": health_base,
            "REDIS_PASSWORD": canary,
        },
    )
    assert canary not in proc.stdout
    assert canary not in proc.stderr
    # The heartbeat command itself is issued without -a/--pass flags (source-level pin).
    source = SCRIPT.read_text()
    assert "redis-cli -a" not in source and "redis-cli --pass" not in source


# --------------------------------------------------------------------------- P9-07 ingest-status
# ADDITIVE signal for the scheduled-ingestion crons (ADR-028 decision 5 / P9-07): the
# worker's arq ingest jobs write last-ingest-status.json {ok, ts, detail} into the
# ingest-status volume; the script reads it with the SAME freshness + anchored-ok
# discipline as the backup legs.
#   ok+fresh ⇒ PASS · ok=false ⇒ FAIL · stale beyond the window ⇒ FAIL (this is the
#   DEAD-CRON case: a cron that stops firing leaves a file that goes stale) ·
#   absent ⇒ WARN "not configured/running" (opt-in-absent is healthy-by-posture, the
#   drill/copy convention).
# Assertion discipline (ddd15fa / UTC-08 flake class): every assertion about a
# producer-detail token is scoped to the ingest-status VERDICT LINE — whole-stdout
# substring checks collide with the UTC hour inside the header timestamp.


def _verdict_line(output: str, signal: str) -> str:
    return next((ln for ln in output.splitlines() if ln.startswith(signal)), "")


def _write_ingest_file(
    status_dir: Path, ok: bool, age_seconds: float, detail: str = "daily legs ok"
) -> None:
    (status_dir / INGEST_FILE).write_text(_status_line(ok, age_seconds, detail))


def test_ingest_ok_fresh_is_pass(
    stub_bin: Path, tmp_path: Path, health_base: str
) -> None:
    status_dir = tmp_path / "status"
    status_dir.mkdir()
    (status_dir / DRILL_FILE).write_text(_status_line(True, 60, "capture verified"))
    (status_dir / COPY_FILE).write_text(_status_line(True, 120, "copy is up to date"))
    _write_ingest_file(status_dir, True, 30, "daily: cisa_kev=ok(12) taxii=off")

    proc = _run(
        stub_bin,
        status_dir,
        env_extra={**_healthy_env(tmp_path), "OPS_API_BASE": health_base},
    )

    assert proc.returncode == 0, proc.stdout + proc.stderr
    verdicts = _verdicts(proc.stdout)
    assert verdicts["ingest-status"] == "PASS"
    line = _verdict_line(proc.stdout, "ingest-status")
    assert "last ingest ok" in line, line


def test_ingest_ok_false_is_fail_with_scoped_detail(
    stub_bin: Path, tmp_path: Path, health_base: str
) -> None:
    # A failed ingestion leg FAILS the daily-check signal and surfaces the producer
    # detail — scoped to the verdict line (the ddd15fa discipline).
    status_dir = tmp_path / "status"
    status_dir.mkdir()
    (status_dir / DRILL_FILE).write_text(_status_line(True, 60, "capture verified"))
    (status_dir / COPY_FILE).write_text(_status_line(True, 60, "up to date"))
    _write_ingest_file(
        status_dir, False, 30, "daily: cisa_kev=FAILED(RuntimeError: boom) taxii=off"
    )

    proc = _run(
        stub_bin,
        status_dir,
        env_extra={**_healthy_env(tmp_path), "OPS_API_BASE": health_base},
    )

    assert proc.returncode == 1, proc.stdout + proc.stderr
    verdicts = _verdicts(proc.stdout)
    assert verdicts["ingest-status"] == "FAIL"
    line = _verdict_line(proc.stdout, "ingest-status")
    assert "cisa_kev=FAILED" in line, line
    assert "boom" in line, line
    assert "last ingest ok" not in line, line
    # Legs are independent: the backup legs keep their own verdicts.
    assert verdicts["drill-status"] == "PASS"
    assert verdicts["copy-status"] == "PASS"


def test_ingest_stale_is_fail_dead_cron_semantics(
    stub_bin: Path, tmp_path: Path, health_base: str
) -> None:
    # THE dead-cron contract: a cron that stops firing leaves a status file whose ts
    # ages past the freshness window — the signal must FAIL, exactly like the backup
    # legs (72h old vs the default 48h window).
    status_dir = tmp_path / "status"
    status_dir.mkdir()
    (status_dir / DRILL_FILE).write_text(_status_line(True, 60, "capture verified"))
    (status_dir / COPY_FILE).write_text(_status_line(True, 60, "up to date"))
    _write_ingest_file(status_dir, True, 72 * 3600, "daily legs ok")

    proc = _run(
        stub_bin,
        status_dir,
        env_extra={**_healthy_env(tmp_path), "OPS_API_BASE": health_base},
    )

    assert proc.returncode == 1, proc.stdout + proc.stderr
    assert _verdicts(proc.stdout)["ingest-status"] == "FAIL"
    line = _verdict_line(proc.stdout, "ingest-status")
    assert "stale" in line, line
    assert _verdicts(proc.stdout)["drill-status"] == "PASS"  # legs independent


def test_ingest_absent_is_warn_opt_in_posture(
    stub_bin: Path, tmp_path: Path, health_base: str
) -> None:
    # No ingest file (INGEST_ENABLED=false, or the stack predates P9-07): WARN, never
    # FAIL — opt-in-absent is healthy-by-posture, the drill/copy convention.
    status_dir = tmp_path / "status"
    status_dir.mkdir()
    (status_dir / DRILL_FILE).write_text(_status_line(True, 60, "capture verified"))
    (status_dir / COPY_FILE).write_text(_status_line(True, 60, "up to date"))

    proc = _run(
        stub_bin,
        status_dir,
        env_extra={**_healthy_env(tmp_path), "OPS_API_BASE": health_base},
    )

    assert proc.returncode == 0, proc.stdout + proc.stderr
    verdicts = _verdicts(proc.stdout)
    assert verdicts["ingest-status"] == "WARN"
    line = _verdict_line(proc.stdout, "ingest-status")
    assert "not configured/running" in line, line


def test_ingest_malformed_is_fail_and_all_signals_still_report(
    stub_bin: Path, tmp_path: Path, health_base: str
) -> None:
    status_dir = tmp_path / "status"
    status_dir.mkdir()
    (status_dir / DRILL_FILE).write_text(_status_line(True, 60, "ok"))
    (status_dir / COPY_FILE).write_text(_status_line(True, 60, "ok"))
    (status_dir / INGEST_FILE).write_text("not json at all")

    proc = _run(
        stub_bin,
        status_dir,
        env_extra={**_healthy_env(tmp_path), "OPS_API_BASE": health_base},
    )

    assert proc.returncode == 1, proc.stdout + proc.stderr
    verdicts = _verdicts(proc.stdout)
    assert verdicts["ingest-status"] == "FAIL"
    assert len(verdicts) == len(SIGNALS), f"all seven signals must still report: {verdicts}"


def test_ingest_read_via_compose_run_fallback(
    stub_bin: Path, tmp_path: Path, health_base: str
) -> None:
    # Docker Desktop posture: no OPS_STATUS_DIR and no host-readable mountpoint — the
    # ingest leg must fall back to the one-off container read (the worker service, the
    # stack's always-on writer) with the same verdict logic as the direct read.
    env = {
        **_healthy_env(tmp_path),
        "OPS_API_BASE": health_base,
        "STUB_MOUNTPOINT": "/nonexistent-mac-style-mountpoint",
        "STUB_RUN_MODE": "ok",
        "STUB_RUN_CONTENT": _status_line(True, 60, "daily legs ok").rstrip("\n"),
    }
    proc = _run(stub_bin, None, env_extra=env)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    verdicts = _verdicts(proc.stdout)
    assert verdicts["ingest-status"] == "PASS"

    # Genuinely absent in the container (exit 42) ⇒ WARN, never FAIL.
    proc = _run(stub_bin, None, env_extra={**env, "STUB_RUN_MODE": "missing"})
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert _verdicts(proc.stdout)["ingest-status"] == "WARN"


def test_ingest_compose_run_directory_entry_is_fail(
    stub_bin: Path, tmp_path: Path, health_base: str
) -> None:
    # QA-17 F-05-04(1) discipline applies to the ingest leg too: a DIRECTORY where the
    # status file should be is a read error (FAIL), never the benign opt-in-absent WARN.
    env = {
        **_healthy_env(tmp_path),
        "OPS_API_BASE": health_base,
        "STUB_MOUNTPOINT": "/nonexistent-mac-style-mountpoint",
        "STUB_RUN_MODE": "dir",  # stub exit 43 = directory-where-file-should-be
    }
    proc = _run(stub_bin, None, env_extra=env)
    assert proc.returncode == 1, proc.stdout + proc.stderr
    verdicts = _verdicts(proc.stdout)
    assert verdicts["ingest-status"] == "FAIL", proc.stdout
    assert verdicts["drill-status"] == "FAIL"  # legs independent — both harden the same


def test_ingest_read_path_source_pins() -> None:
    # Source-level pins for the read-path alignment the task brief asks QA to
    # scrutinise: the volume name, the worker container path and the fallback vehicle
    # must match docker-compose.yml (ingest-status volume at /ingest-status on the
    # worker) — a drift here silently turns every live read into a WARN/FAIL.
    source = SCRIPT.read_text()
    assert "threatactors_ingest-status" in source, (
        "the ingest volume default must match compose project name + volume"
    )
    assert "compose run --rm --no-deps worker" in source, (
        "the Docker Desktop fallback must read through the worker service (the writer)"
    )
    assert "/ingest-status/$name" in source, "the in-container path must match the mount"
    assert "elif [ -d /ingest-status/$name ]; then exit 43" in source, (
        "the fallback read must distinguish a directory from an absent file (F-05-04)"
    )


def test_ingest_compose_source_pins() -> None:
    # F-18-03 (QA review 18): the script-side pins above catch SCRIPT drift only —
    # QA mutation-proved the COMPOSE side was unpinned (renaming the volume in
    # docker-compose.yml alone left all 36 tests green). This is the compose-side
    # mirror, same harness (source-level, no stack needed). The worker service —
    # the stack's only ingest-status writer — must mount the ingest-status volume
    # at /ingest-status, and the volume must be declared. A removed MOUNT would
    # mask a healthy ingest as WARN-absent (the reader would never see the
    # worker's writes); a renamed volume still drifts the documented read path.
    compose = COMPOSE.read_text()

    # The top-level volumes block must declare the ingest-status volume (the
    # script's default threatactors_ingest-status derives from project + volume).
    assert re.search(r"(?m)^  ingest-status:[ \t]*(#.*)?$", compose), (
        "docker-compose.yml must declare the ingest-status volume in the "
        "top-level volumes: block"
    )

    # Isolate the worker service block (2-space-indented service keys only; the
    # block ends at the next service or the top-level volumes: block) and assert
    # the mount there — a mount on ANY other service would not be the writer.
    worker_block = re.search(
        r"(?ms)^  worker:\n(.*?)(?=^  [A-Za-z0-9_-]+:|^volumes:|\Z)", compose
    )
    assert worker_block is not None, "the worker service is missing from docker-compose.yml"
    assert re.search(
        r"(?m)^[ \t]*-[ \t]*ingest-status:/ingest-status[ \t]*$", worker_block.group(1)
    ), (
        "the worker must mount ingest-status at /ingest-status — the path "
        "INGEST_STATUS_DIR defaults to and scripts/ops-status.sh reads"
    )
