#!/usr/bin/env bash
# Compose stack smoke test (P1-02). Proves: all four services reach "healthy", /readyz returns
# 200 from INSIDE the api container against real Postgres+Redis, the arq worker heartbeat key
# is alive in Redis, and a noop_ping job completes an enqueue→execute→result round-trip.
#
# Usage:   scripts/compose-smoke.sh [--down]
#          COMPOSE_ARGS="-f docker-compose.yml -f docker-compose.test.yml" scripts/compose-smoke.sh
# Exit 0 = all checks pass. Wired into CI as a blocking job in P1-07.
set -euo pipefail
cd "$(dirname "$0")/.."

COMPOSE="docker compose ${COMPOSE_ARGS:-}"
DOWN="${1:-}"
FAIL=0

pass() { echo "PASS: $1"; }
fail() { echo "FAIL: $1"; FAIL=1; }

echo "==> docker compose up -d --wait"
# shellcheck disable=SC2086
$COMPOSE up -d --wait || { echo "FAIL: stack did not become healthy within compose wait budget"; exit 1; }

for svc in postgres redis api worker; do
  # shellcheck disable=SC2086
  health=$($COMPOSE ps --format '{{.Service}} {{.Health}}' | awk -v s="$svc" '$1==s{print $2}')
  if [ "$health" = "healthy" ]; then pass "$svc healthy"; else fail "$svc health=${health:-unknown}"; fi
done

# /readyz from inside the api container — proves cross-container Postgres+Redis reachability.
if $COMPOSE exec -T api python -c \
  "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://localhost:8000/api/v1/readyz', timeout=5).status==200 else 1)"; then
  pass "/readyz -> 200 from inside api container"
else
  fail "/readyz not 200 inside api container"
fi

# arq heartbeat key (TTL-bounded, refreshed by the worker loop) proves worker liveness via Redis.
if $COMPOSE exec -T worker python -c \
  "import os,sys; from redis import Redis; sys.exit(0 if Redis.from_url(os.environ['REDIS_URL']).exists('arq:queue:health-check') else 1)"; then
  pass "worker heartbeat key present in Redis"
else
  fail "worker heartbeat key missing — worker not talking to Redis"
fi

# Full queue round-trip through the running worker, enqueued from the api container.
if $COMPOSE exec -T api python - <<'PY'
import asyncio
import os

from arq import create_pool
from arq.connections import RedisSettings


async def main() -> None:
    pool = await create_pool(RedisSettings.from_dsn(os.environ["REDIS_URL"]))
    job = await pool.enqueue_job("noop_ping")
    result = await job.result(timeout=15)
    await pool.aclose()
    assert result == "pong", f"expected pong, got {result!r}"


asyncio.run(main())
PY
then
  pass "noop_ping enqueue→execute→result round-trip (worker executed job)"
else
  fail "noop_ping queue round-trip failed"
fi

if [ "$DOWN" = "--down" ]; then
  echo "==> docker compose down"
  $COMPOSE down >/dev/null 2>&1 || true
fi

if [ "$FAIL" -eq 0 ]; then echo "SMOKE OK"; else echo "SMOKE FAILED"; exit 1; fi
