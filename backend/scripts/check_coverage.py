#!/usr/bin/env python3
"""P1-07 coverage gate: enforce floors and detect regressions vs the main baseline.

Reads a backend `coverage json` report and a frontend vitest `json-summary`, then checks:

  * services/ and connectors/ aggregate >= 85% (groups with no files are reported n/a)
  * backend overall >= 75%
  * frontend logic modules (statements) >= 80%
  * optional --baseline JSON ({backend_overall, backend_services, [backend_connectors],
    frontend_logic}): any metric strictly below the baseline fails as a regression,
    even when above its floor.

Exit 0 = pass; exit 1 = violation (details printed to stdout).
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

SERVICES_FLOOR = 85.0
CONNECTORS_FLOOR = 85.0
OVERALL_FLOOR = 75.0
FRONTEND_LOGIC_FLOOR = 80.0
EPSILON = 1e-9


def _load(path: Path, label: str) -> dict[str, object]:
    if not path.is_file():
        print(f"FAIL: {label} file not found: {path}")
        raise SystemExit(1)
    with path.open(encoding="utf-8") as fh:
        return json.load(fh)


def _group_pct(files: dict[str, object], needle: str) -> tuple[float | None, int]:
    """Statement-weighted coverage for paths containing `needle` (e.g. 'app/services')."""
    total_stmts = 0.0
    covered_weighted = 0.0
    count = 0
    for path, entry in files.items():
        if needle not in path.replace("\\", "/"):
            continue
        summary = entry["summary"]  # type: ignore[index]
        pct = float(summary["percent_covered"])
        stmts = float(summary.get("num_statements") or 1)
        total_stmts += stmts
        covered_weighted += pct * stmts
        count += 1
    if count == 0:
        return None, 0
    return covered_weighted / total_stmts, count


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--backend-json", required=True, type=Path)
    parser.add_argument("--frontend-summary", required=True, type=Path)
    parser.add_argument("--baseline", type=Path, default=None)
    parser.add_argument(
        "--emit-baseline",
        type=Path,
        default=None,
        help="write current metrics as a baseline JSON (used by the main-branch CI job)",
    )
    args = parser.parse_args(argv)

    backend = _load(args.backend_json, "backend coverage json")
    frontend = _load(args.frontend_summary, "frontend coverage summary")

    totals = backend["totals"]  # type: ignore[typeddict-item]
    overall = float(totals["percent_covered"])
    files = backend.get("files", {})  # type: ignore[assignment]
    services_pct, _ = _group_pct(files, "app/services")
    connectors_pct, n_conn = _group_pct(files, "app/connectors")

    frontend_logic = float(frontend["total"]["statements"]["pct"])  # type: ignore[index]

    metrics: dict[str, tuple[float | None, float | None]] = {
        "backend_overall": (overall, OVERALL_FLOOR),
        "backend_services": (services_pct, SERVICES_FLOOR),
        "backend_connectors": (connectors_pct, CONNECTORS_FLOOR if n_conn else None),
        "frontend_logic": (frontend_logic, FRONTEND_LOGIC_FLOOR),
    }

    failures: list[str] = []
    for name, (value, floor) in metrics.items():
        if value is None:
            print(f"  {name}: n/a (no files)")
            continue
        line = f"{value:.2f}%"
        if floor is not None and value + EPSILON < floor:
            failures.append(f"FAIL: {name} coverage {line} below floor {floor:.0f}%")
            print(f"  {name}: {line} BELOW FLOOR {floor:.0f}%")
        else:
            suffix = f" (floor {floor:.0f}%)" if floor is not None else ""
            print(f"  {name}: {line}{suffix}")

    if args.baseline is not None:
        baseline = _load(args.baseline, "baseline json")
        for name, (value, _) in metrics.items():
            base = baseline.get(name)
            if value is None or base is None:
                continue
            if value + EPSILON < float(base):
                failures.append(
                    f"FAIL: regression — {name} {value:.2f}% below main baseline {float(base):.2f}%"
                )
                print(f"  {name}: REGRESSION vs baseline {float(base):.2f}%")

    if args.emit_baseline is not None:
        payload = {name: value for name, (value, _) in metrics.items() if value is not None}
        args.emit_baseline.parent.mkdir(parents=True, exist_ok=True)
        args.emit_baseline.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    if failures:
        for msg in failures:
            print(msg)
        return 1
    print("coverage gate PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
