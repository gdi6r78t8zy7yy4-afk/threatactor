"""Regenerate tests/authz_manifest.json skeleton from the live OpenAPI surface.

Existing expectations are preserved; brand-new routes appear with "TBD" values which fail
the manifest-shape test until an analyst declares them. Run from backend/:
    .venv/bin/python scripts/gen_authz_manifest.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

MANIFEST = Path(__file__).resolve().parents[1] / "tests" / "authz_manifest.json"


def main() -> int:
    from app.main import create_app

    app = create_app()
    routes = sorted(
        f"{m.upper()} {p}"
        for p, ops in app.openapi()["paths"].items()
        for m in ops
        if m.upper() in {"GET", "POST", "PUT", "PATCH", "DELETE"}
    )
    old: dict[str, dict[str, str]] = json.loads(MANIFEST.read_text()) if MANIFEST.exists() else {}
    roles = ("unauth", "reader", "analyst", "admin")
    merged = {r: (old.get(r) or dict.fromkeys(roles, "TBD")) for r in routes}
    stale = sorted(set(old) - set(routes))
    MANIFEST.write_text(json.dumps(merged, indent=2) + "\n")
    print(f"wrote {len(merged)} route entries; new/TBD: "
          f"{[r for r in routes if old.get(r) is None]}; stale removed: {stale}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
