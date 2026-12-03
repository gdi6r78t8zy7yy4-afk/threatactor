#!/usr/bin/env bash
# P7-04 clean-clone deploy verification — proves a FRESH CLONE can actually be operated.
#
#   scripts/clean-clone-test.sh
#
# Clones the repo (tracked files only) into a temp dir, generates .env from .env.example
# with unique ports + random secrets, brings up an isolated compose stack
# (COMPOSE_PROJECT_NAME=threatactors-clone — never touches the dev stack), then runs the
# documented operator flow verbatim: make migrate → make seed-demo → healthz green →
# login probe → actors list non-empty. Any failure exits non-zero with context.
#
# This caught a real defect on first run: the backend image shipped neither alembic.ini
# nor migrations/, so `make migrate` (compose exec api alembic upgrade head) had failed
# since P1 — host-side migration habits masked it for every phase.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/threatactors-clone.XXXXXX")"
CLONE="$WORK/repo"
PROJ=threatactors-clone
PG_PORT=5433 REDIS_PORT=6380 API_PORT=8009

cleanup() {
  (cd "$CLONE" 2>/dev/null && COMPOSE_PROJECT_NAME=$PROJ docker compose down -v --remove-orphans >/dev/null 2>&1) || true
  rm -rf "$WORK"
}
trap cleanup EXIT

step() { echo "=== $*"; }
die()  { echo "clean-clone: FAILED — $*" >&2; exit 1; }

[[ -z "$(git -C "$ROOT" status --porcelain)" ]] \
  || die "working tree dirty — commit first so the clone tests exactly what ships"

step "clone (tracked files only) → $CLONE"
git clone --quiet "$ROOT" "$CLONE"
echo "cloned $(git -C "$CLONE" rev-parse --short HEAD)"

step "generate .env from .env.example (unique ports, random secrets)"
[[ -f "$CLONE/.env.example" ]] || die ".env.example missing — fresh clone cannot configure itself"
PGPW=$(openssl rand -hex 32); RDPW=$(openssl rand -hex 32); JWT=$(openssl rand -hex 32)
sed -e "s|^POSTGRES_PASSWORD=.*|POSTGRES_PASSWORD=$PGPW|" \
    -e "s|^REDIS_PASSWORD=.*|REDIS_PASSWORD=$RDPW|" \
    -e "s|^JWT_SECRET=.*|JWT_SECRET=$JWT|" \
    -e "s|^POSTGRES_PORT=.*|POSTGRES_PORT=$PG_PORT|" \
    -e "s|^REDIS_PORT=.*|REDIS_PORT=$REDIS_PORT|" \
    -e "s|^API_PORT=.*|API_PORT=$API_PORT|" \
    -e "s|^CTI_IMAGE_TAG=.*|CTI_IMAGE_TAG=clone-test|" \
    "$CLONE/.env.example" >"$CLONE/.env"

cd "$CLONE"
export COMPOSE_PROJECT_NAME=$PROJ

step "compose up --build (isolated stack; dev stack untouched)"
docker compose up -d --build >/dev/null 2>&1 || docker compose logs --tail=40

wait_healthy() { # service, max seconds
  local svc=$1 deadline=$((SECONDS + ${2:-180}))
  while (( SECONDS < deadline )); do
    [[ "$(docker inspect -f '{{.State.Health.Status}}' "${PROJ}-${svc}-1" 2>/dev/null)" == healthy ]] && return 0
    sleep 3
  done
  die "service $svc never became healthy"; }

wait_healthy postgres 180; wait_healthy redis 120
echo "postgres + redis healthy (api expected unhealthy until migrations land — readyz gates it)"

step "make migrate"
make migrate | tail -3 || { docker compose logs --tail=30 api; die "make migrate failed"; }

step "make seed-demo (per-run random password — KI-010: no committed default)"
export DEMO_PASSWORD="$(python3 -c 'import secrets;print(secrets.token_urlsafe(18))')"
make seed-demo | tail -2 || { docker compose logs --tail=30 api; die "seed-demo failed"; }

wait_healthy api 180
step "healthz/readyz green"
curl -fsS "http://127.0.0.1:$API_PORT/api/v1/healthz" >/dev/null || die "healthz not reachable"
curl -fsS "http://127.0.0.1:$API_PORT/api/v1/readyz" >/dev/null || die "readyz not green after migrate+seed"
echo "healthz + readyz: 200"

step "login probe (demo-analyst) + actors list non-empty"
JAR="$WORK/cookies.txt"
curl -fsS -c "$JAR" -H 'Content-Type: application/json' \
  -d "{\"email\":\"demo-analyst@acme.example\",\"password\":\"$DEMO_PASSWORD\"}" \
  "http://127.0.0.1:$API_PORT/api/v1/auth/login" >/dev/null || die "demo login failed"
TOTAL=$(curl -fsS -b "$JAR" "http://127.0.0.1:$API_PORT/api/v1/actors?limit=5" \
  | python3 -c 'import json,sys; print(len(json.load(sys.stdin)["items"]))')
[[ $TOTAL -ge 4 ]] || die "expected >=4 demo actors via API, got $TOTAL"
echo "login OK; /api/v1/actors total=$TOTAL"

step "teardown (down -v, temp dir removed by trap)"
docker compose down -v >/dev/null 2>&1
trap - EXIT; rm -rf "$WORK"
echo "clean-clone: PASS — fresh clone → up → migrate → seed → healthz green → API serves demo data"
