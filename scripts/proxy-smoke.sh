#!/usr/bin/env bash
# Production proxy smoke test (P9-02 — ADR-028 decision 1: TLS edge + Caddy reverse proxy).
#
# Brings up the base stack WITH the production overlay and proves the TLS edge end-to-end:
#
#   1. `docker compose config` parses the merged base+overlay cleanly.
#   2. Caddyfile is valid — `caddy validate` inside the proxy container.
#   3. HTTP -> HTTPS redirect (301/308) with an https Location.
#   4. HTTPS serves /api/v1/healthz 200 — FULL certificate verification (for the localhost
#      site the Caddy internal-CA root is extracted from the container; for a real domain
#      system trust applies). Never -k.
#   5. HSTS (set by Caddy at the edge) + the app's security headers (P7-01) survive the proxy.
#   6. Only the proxy binds public ports: api/postgres/redis are loopback-only, worker
#      publishes nothing, the proxy exposes the 80/443 host ports.
#   7. Production env wired into api: ENVIRONMENT=production, TRUSTED_PROXY_HOPS >= 1,
#      CORS_ORIGINS contains no wildcard (ADR-009 credential mode).
#   8. KI-007 mechanism behind the proxy: the /auth/refresh limiter keys on the RIGHTMOST
#      X-Forwarded-For entry (the one Caddy sets) — a forged XFF left of the edge cannot
#      mint a fresh bucket (5 attempts exhaust one shared bucket; a second forged IP value
#      stays rate-limited).
#   9. Base-stack regression: api still reachable on its 127.0.0.1 host port (overlay adds
#      no change to base behaviour).
#
# Usage:   scripts/proxy-smoke.sh [--down]
#          COMPOSE_ARGS="-f docker-compose.yml -f docker-compose.prod.yml" scripts/proxy-smoke.sh
# Exit 0 = all checks pass. The script starts the stack itself (`up -d --wait`); pass --down
# to tear it down afterwards.
#
# Assumption: default rate-limit budget (5 attempts / 60s window — app defaults, not exposed
# in .env.example). If LOGIN_RATE_LIMIT_ATTEMPTS is ever overridden, update check 8.
set -euo pipefail
cd "$(dirname "$0")/.."

COMPOSE="docker compose ${COMPOSE_ARGS:--f docker-compose.yml -f docker-compose.prod.yml}"
DOWN="${1:-}"
FAIL=0

pass() { echo "PASS: $1"; }
fail() { echo "FAIL: $1"; FAIL=1; }

# --- preconditions ---------------------------------------------------------------------------
if [ ! -f docker-compose.prod.yml ] || [ ! -f Caddyfile ]; then
  fail "production overlay incomplete (need docker-compose.prod.yml + Caddyfile)"
  echo "PROXY SMOKE FAILED"
  exit 1
fi

echo "==> docker compose up -d --wait (base + production overlay)"
# shellcheck disable=SC2086
if ! $COMPOSE up -d --wait; then
  fail "stack did not become healthy within the compose wait budget"
  echo "PROXY SMOKE FAILED"
  exit 1
fi

PROXY_CID=$($COMPOSE ps -q proxy)
if [ -z "$PROXY_CID" ]; then
  fail "proxy container is not running"
  echo "PROXY SMOKE FAILED"
  exit 1
fi

# Runtime facts derived from the RUNNING stack (never by parsing .env).
SITE=$($COMPOSE exec -T proxy printenv PROXY_SITE_ADDRESS 2>/dev/null || true)
if [ -z "$SITE" ]; then
  fail "PROXY_SITE_ADDRESS not set inside the proxy container"
  echo "PROXY SMOKE FAILED"
  exit 1
fi
HTTP_PORT=$(docker inspect --format '{{(index .NetworkSettings.Ports "80/tcp" 0).HostPort}}' "$PROXY_CID" 2>/dev/null || true)
HTTPS_PORT=$(docker inspect --format '{{(index .NetworkSettings.Ports "443/tcp" 0).HostPort}}' "$PROXY_CID" 2>/dev/null || true)
if [ -z "$HTTP_PORT" ] || [ -z "$HTTPS_PORT" ]; then
  fail "proxy does not publish host ports for container 80/443"
  echo "PROXY SMOKE FAILED"
  exit 1
fi
echo "    site=${SITE} http=${HTTP_PORT} https=${HTTPS_PORT}"

# TLS verification material: for the localhost site, extract Caddy's internal-CA root from the
# container and verify against it (no -k). For a real domain, system trust applies.
SMOKE_TMP=$(mktemp -d)
trap 'rm -rf "$SMOKE_TMP"' EXIT
CURL_TLS=()
case "$SITE" in
  localhost|127.0.0.1)
    ROOT_CRT=$($COMPOSE exec -T proxy sh -c 'find /data -name root.crt -path "*authorities/local*" 2>/dev/null | head -1' || true)
    if [ -n "$ROOT_CRT" ]; then
      $COMPOSE exec -T proxy cat "$ROOT_CRT" > "$SMOKE_TMP/root.crt"
      CURL_TLS=(--cacert "$SMOKE_TMP/root.crt")
    else
      fail "could not locate the Caddy internal CA root cert in the proxy container"
    fi
    ;;
esac

# curl through the edge with the proper TLS verification material.
edge_curl() {
  curl -sS "${CURL_TLS[@]+"${CURL_TLS[@]}"}" "$@"
}

# --- 1. merged compose config parses ----------------------------------------------------------
if $COMPOSE config -q >/dev/null 2>&1; then
  pass "docker compose config parses (base + production overlay)"
else
  fail "docker compose config does not parse"
fi

# --- 2. Caddyfile valid inside the proxy container ---------------------------------------------
if $COMPOSE exec -T proxy caddy validate --config /etc/caddy/Caddyfile >/dev/null 2>&1; then
  pass "caddy validate: Caddyfile is valid"
else
  fail "caddy validate rejected the Caddyfile"
fi

# --- 3. HTTP -> HTTPS redirect ------------------------------------------------------------------
redir=$(edge_curl -D - -o /dev/null "http://${SITE}:${HTTP_PORT}/api/v1/healthz" 2>/dev/null || true)
code=$(printf '%s\n' "$redir" | head -1 | awk '{print $2}')
loc=$(printf '%s\n' "$redir" | grep -i '^location:' | head -1 | awk '{print $2}' | tr -d '\r')
if [ "$code" = "308" ] || [ "$code" = "301" ]; then
  pass "HTTP->HTTPS redirect (${code})"
else
  fail "HTTP->HTTPS redirect expected 301/308, got '${code:-no response}'"
fi
case "$loc" in
  https://*) pass "redirect Location is https (${loc})" ;;
  *) fail "redirect Location is not https (got '${loc:-none}')" ;;
esac

# --- 4. HTTPS serves healthz ---------------------------------------------------------------------
code=$(edge_curl -o /dev/null -w '%{http_code}' "https://${SITE}:${HTTPS_PORT}/api/v1/healthz" 2>/dev/null || true)
if [ "$code" = "200" ]; then
  pass "HTTPS GET /api/v1/healthz -> 200 (certificate verified, no -k)"
else
  fail "HTTPS /api/v1/healthz expected 200, got '${code:-no response}'"
fi

# --- 5. HSTS + app security headers survive the proxy --------------------------------------------
hdrs=$(edge_curl -D - -o /dev/null "https://${SITE}:${HTTPS_PORT}/api/v1/healthz" 2>/dev/null || true)
check_header() { # <name> <expected-substring>
  if printf '%s\n' "$hdrs" | grep -Eiq "^$1:.*$2"; then
    pass "edge response carries $1 (contains '$2')"
  else
    fail "edge response missing $1 containing '$2'"
  fi
}
check_header "Strict-Transport-Security" "max-age"   # set by Caddy at the edge
check_header "X-Content-Type-Options" "nosniff"      # app SecurityHeadersMiddleware (P7-01)
check_header "X-Frame-Options" "DENY"                # app SecurityHeadersMiddleware
check_header "Referrer-Policy" "no-referrer"         # app SecurityHeadersMiddleware

# --- 6. only the proxy binds public ports ---------------------------------------------------------
# Host bindings of each service's container. Loopback-only = 127.0.0.1 / ::1 / localhost.
# NOTE: `{{if $cs}}` skips EXPOSEd-but-unpublished entries (docker reports them with a null
# binding list — e.g. the backend image EXPOSEs 8000; that is NOT a host port binding).
bindings_of() { # <service> -> "<containerport> <HostIp>:<HostPort> ..." lines
  local cid
  cid=$($COMPOSE ps -q "$1")
  [ -n "$cid" ] || return 0
  docker inspect --format '{{range $p, $cs := .NetworkSettings.Ports}}{{if $cs}}{{$p}} {{range $cs}}{{.HostIp}}:{{.HostPort}} {{end}}{{"\n"}}{{end}}{{end}}' "$cid"
}
count_lines() { awk 'NF{c++} END{print c+0}'; }

for svc in postgres redis api; do
  b=$(bindings_of "$svc")
  n=$(printf '%s\n' "$b" | count_lines)
  bad=$(printf '%s\n' "$b" | awk 'NF{for(i=2;i<=NF;i++) print $i}' \
    | grep -Evc '^(127\.0\.0\.1|::1|localhost):[0-9]+$' || true)
  if [ "$bad" -ne 0 ]; then
    fail "$svc has $bad non-loopback (public) host binding(s): $(printf '%s\n' "$b" | awk 'NF{printf "%s ", $2}')"
  elif [ "$n" -ge 1 ]; then
    pass "$svc publishes loopback-only host bindings: $(printf '%s\n' "$b" | awk 'NF{printf "%s ", $2}')"
  else
    fail "$svc publishes no host ports (unexpected — base stack binding lost)"
  fi
done

b=$(bindings_of worker)
if [ "$(printf '%s\n' "$b" | count_lines)" -eq 0 ]; then
  pass "worker publishes no host ports"
else
  fail "worker unexpectedly publishes host ports: $(printf '%s\n' "$b" | awk 'NF{printf "%s ", $2}')"
fi

pb=$(docker inspect --format '{{range $p, $cs := .NetworkSettings.Ports}}{{if $cs}}{{$p}} {{range $cs}}{{.HostIp}}:{{.HostPort}} {{end}}{{"\n"}}{{end}}{{end}}' "$PROXY_CID")
if printf '%s\n' "$pb" | grep -q '^80/tcp ' && printf '%s\n' "$pb" | grep -q '^443/tcp '; then
  pass "proxy binds the public edge ports: $(printf '%s\n' "$pb" | awk 'NF{printf "%s ", $2}')"
else
  fail "proxy does not expose container 80+443 on host ports"
fi

# --- 7. production env wired into api ---------------------------------------------------------------
env_of() { $COMPOSE exec -T api printenv "$1" 2>/dev/null || true; }
envr=$(env_of ENVIRONMENT)
hops=$(env_of TRUSTED_PROXY_HOPS)
cors=$(env_of CORS_ORIGINS)
if [ "$envr" = "production" ]; then
  pass "api runs ENVIRONMENT=production (Secure cookies)"
else
  fail "api ENVIRONMENT='${envr:-unset}' (expected production)"
fi
case "$hops" in
  ''|*[!0-9]*) fail "api TRUSTED_PROXY_HOPS not numeric (got '${hops:-unset}')" ;;
  *) if [ "$hops" -ge 1 ]; then
       pass "api TRUSTED_PROXY_HOPS=$hops (>=1 — rate-limit keys derive from the edge, KI-007)"
     else
       fail "api TRUSTED_PROXY_HOPS=0 — edge XFF ignored, rate-limit keys on the socket IP"
     fi ;;
esac
case "$cors" in
  *'*'*) fail "api CORS_ORIGINS contains a wildcard (forbidden under credential mode, ADR-009)" ;;
  *) pass "api CORS_ORIGINS has no wildcard (value: '${cors:-unset}')" ;;
esac

# --- 8. KI-007: rate-limit keys derive from the edge; forged XFF cannot mint buckets ------------------
# /auth/refresh enforces its limiter BEFORE token validation and takes no body (the token is a
# cookie), so plain POSTs through the edge exercise the real keying path. App defaults:
# 5 attempts / 60s window.
flush_refresh_rl() {
  $COMPOSE exec -T redis sh -c \
    "redis-cli --no-auth-warning --scan --pattern 'refresh:rl:*' | xargs -r redis-cli --no-auth-warning del" \
    >/dev/null 2>&1 || true
}
post_refresh() { # <forged XFF value> -> HTTP status code
  edge_curl -o /dev/null -w '%{http_code}' -X POST -H "X-Forwarded-For: $1" \
    "https://${SITE}:${HTTPS_PORT}/api/v1/auth/refresh" 2>/dev/null || true
}
flush_refresh_rl
codes=""
i=1
while [ "$i" -le 5 ]; do
  codes="$codes $(post_refresh 9.9.9.9)"
  i=$((i+1))
done
if [ "$codes" = " 401 401 401 401 401" ]; then
  pass "refresh limiter: 5 attempts through the edge -> 401 x5 (one shared bucket; forged XFF 9.9.9.9 ignored for keying)"
else
  fail "refresh limiter: expected 401 x5 through the edge, got '${codes:-none}'"
fi
sixth=$(post_refresh 9.9.9.9)
if [ "$sixth" = "429" ]; then
  pass "refresh limiter: 6th attempt -> 429 (bucket exhausted)"
else
  fail "refresh limiter: expected 429 on 6th attempt, got '${sixth:-none}'"
fi
seventh=$(post_refresh 8.8.8.8) # different forged XFF — must NOT mint a fresh bucket
if [ "$seventh" = "429" ]; then
  pass "KI-007: forged XFF left of the edge cannot mint a new bucket (still 429 with XFF 8.8.8.8)"
else
  fail "KI-007: forged XFF escaped the bucket (got '${seventh:-none}' with a different XFF) — edge XFF handling wrong"
fi
flush_refresh_rl # leave no residue in the dev stack's Redis

# --- 9. base-stack regression: api still on its loopback host port ------------------------------------
API_CID=$($COMPOSE ps -q api)
api_host_port=$(docker inspect --format '{{(index .NetworkSettings.Ports "8000/tcp" 0).HostPort}}' "$API_CID" 2>/dev/null || true)
if [ -n "$api_host_port" ]; then
  code=$(curl -sS -o /dev/null -w '%{http_code}' "http://127.0.0.1:${api_host_port}/api/v1/healthz" 2>/dev/null || true)
  if [ "$code" = "200" ]; then
    pass "base stack unchanged: api still serves 127.0.0.1:${api_host_port}/api/v1/healthz -> 200"
  else
    fail "api loopback host port ${api_host_port} no longer serves healthz (got '${code:-none}')"
  fi
else
  fail "api publishes no host port (base-stack binding lost)"
fi

if [ "$DOWN" = "--down" ]; then
  echo "==> docker compose down"
  # shellcheck disable=SC2086
  $COMPOSE down >/dev/null 2>&1 || true
fi

if [ "$FAIL" -eq 0 ]; then echo "PROXY SMOKE OK"; else echo "PROXY SMOKE FAILED"; exit 1; fi