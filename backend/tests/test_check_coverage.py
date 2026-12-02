"""Red-first tests for scripts/check_coverage.py (P1-07 coverage gate)."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "check_coverage.py"


def _backend_json(tmp: Path, overall: float, services: float) -> Path:
    # coverage-py `json` export shape (subset the script must read).
    def pct(p: float) -> dict[str, float]:
        return {"percent_covered": p}

    files = {
        "app/services/auth_service.py": {"summary": pct(services)},
        "app/api/v1/auth.py": {"summary": pct(95.0)},
        "app/cli.py": {"summary": pct(0.0)},
    }
    data = {"totals": pct(overall), "files": files}
    p = tmp / "backend.json"
    p.write_text(json.dumps(data))
    return p


def _frontend_json(tmp: Path, stmts: float) -> Path:
    data = {"total": {"statements": {"pct": stmts}}}
    p = tmp / "front-summary.json"
    p.write_text(json.dumps(data))
    return p


def _run(
    backend: Path, frontend: Path, baseline: Path | None = None
) -> subprocess.CompletedProcess[str]:
    cmd = [sys.executable, str(SCRIPT), "--backend-json", str(backend),
           "--frontend-summary", str(frontend)]
    if baseline:
        cmd += ["--baseline", str(baseline)]
    return subprocess.run(cmd, capture_output=True, text=True)


def test_passes_when_all_floors_met(tmp_path: Path) -> None:
    b = _backend_json(tmp_path, overall=89.0, services=99.0)
    f = _frontend_json(tmp_path, stmts=98.0)
    r = _run(b, f)
    assert r.returncode == 0, r.stderr + r.stdout


def test_fails_when_services_below_floor(tmp_path: Path) -> None:
    b = _backend_json(tmp_path, overall=89.0, services=73.0)
    f = _frontend_json(tmp_path, stmts=98.0)
    r = _run(b, f)
    assert r.returncode != 0 and "services" in (r.stdout + r.stderr).lower()


def test_fails_when_overall_below_floor(tmp_path: Path) -> None:
    b = _backend_json(tmp_path, overall=70.0, services=99.0)
    f = _frontend_json(tmp_path, stmts=98.0)
    r = _run(b, f)
    assert r.returncode != 0


def test_fails_when_frontend_logic_below_floor(tmp_path: Path) -> None:
    b = _backend_json(tmp_path, overall=89.0, services=99.0)
    f = _frontend_json(tmp_path, stmts=71.0)
    r = _run(b, f)
    assert r.returncode != 0 and "frontend" in (r.stdout + r.stderr).lower()


def test_regression_below_baseline_fails_even_above_floors(tmp_path: Path) -> None:
    baseline = tmp_path / "base.json"
    baseline.write_text(json.dumps({"backend_overall": 89.5, "backend_services": 99.0,
                                    "frontend_logic": 98.0}))
    b = _backend_json(tmp_path, overall=89.4, services=99.0)  # -0.1 vs baseline, above floor
    f = _frontend_json(tmp_path, stmts=98.0)
    r = _run(b, f, baseline)
    assert r.returncode != 0 and "regression" in (r.stdout + r.stderr).lower()


def test_missing_backend_file_fails_loudly(tmp_path: Path) -> None:
    f = _frontend_json(tmp_path, stmts=98.0)
    r = _run(tmp_path / "nope.json", f)
    assert r.returncode != 0 and "not found" in (r.stdout + r.stderr).lower()


def test_emit_baseline_writes_current_metrics(tmp_path: Path) -> None:
    b = _backend_json(tmp_path, overall=89.0, services=99.0)
    f = _frontend_json(tmp_path, stmts=98.0)
    out = tmp_path / "emitted.json"
    cmd = [sys.executable, str(SCRIPT), "--backend-json", str(b),
           "--frontend-summary", str(f), "--emit-baseline", str(out)]
    r = subprocess.run(cmd, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr + r.stdout
    data = json.loads(out.read_text())
    assert data["backend_overall"] == pytest.approx(89.0)
    assert data["backend_services"] == pytest.approx(99.0)
    assert data["frontend_logic"] == pytest.approx(98.0)


def test_emit_baseline_round_trips_as_regression_source(tmp_path: Path) -> None:
    b = _backend_json(tmp_path, overall=89.0, services=99.0)
    f = _frontend_json(tmp_path, stmts=98.0)
    out = tmp_path / "emitted.json"
    subprocess.run([sys.executable, str(SCRIPT), "--backend-json", str(b),
                    "--frontend-summary", str(f), "--emit-baseline", str(out)], check=True)
    b2 = _backend_json(tmp_path, overall=89.0, services=99.0)  # rebuild (tmp file name reused)
    r = _run(b2, f, out)
    assert r.returncode == 0  # equal metrics must NOT count as regression
