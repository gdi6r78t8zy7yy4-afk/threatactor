#!/bin/sh
# P9-05 / ADR-028 decision 4: one-command operations summary for the manual-check
# monitoring posture. Seven signals, one grep-able verdict line each:
#
#   drill-status      last-drill-status.json  (scheduled-backup.sh — capture+drill sidecar)
#   copy-status       last-copy-status.json   (offhost-replicate.sh — off-host restic leg)
#   ingest-status     last-ingest-status.json (worker scheduled-ingestion arq crons —
#                     P9-07 / ADR-028 d5; ingest-status volume, worker-written)
#   disk-headroom     df of the filesystem backing docker's data
#   cert-expiry       the TLS edge's served cert (prod overlay `proxy` service only)
#   worker-heartbeat  arq's TTL health-check key in redis (arq:queue:health-check —
#                     queue name + ':health-check' suffix, arq constants/worker source;
#                     probed empirically on the dev stack 2026-12-17)
#   healthz           api /healthz + /readyz
#
# VERDICTS + EXIT CODE:
#   PASS  signal healthy            WARN  signal absent BY POSTURE (opt-in profiles /
#                                     dev stack without the edge) — never fails the run
#   FAIL  signal unhealthy          any FAIL ⇒ exit 1; zero FAIL ⇒ exit 0.
# A dev stack without the backups/offhost profiles is HEALTHY-BY-POSTURE (WARN), while
# a stale/ok=false status file is a FAIL: the RUNBOOK hooks alert on exactly that.
#
# STATUS-FILE READING (reuses the RUNBOOK hook patterns, in order):
#   1. OPS_STATUS_DIR override (direct read — testing/advanced);
#   2. `docker volume inspect <vol>` → Mountpoint → cat — the RUNBOOK off-host copy hook
#      (works where the host can see the volume path: Linux hosts);
#   3. one-off `docker compose run --rm --no-deps backups sh -c 'cat /dumps/<file>'` —
#      the RUNBOOK drill-hook pattern; required on Docker Desktop (macOS/Windows), where
#      the mountpoint lives inside the VM and is NOT host-readable. A file absent in the
#      container exits 42 ⇒ not-running (WARN); any other failure ⇒ FAIL (never masked
#      as the benign opt-in case).
# Parsing follows the RUNBOOK hooks' grep/sed convention over the producers' fixed
# {ok, ts, detail} format (scheduled-backup.sh / offhost-replicate.sh write exactly
# that shape; detail is printable-ASCII-restricted by both producers). QA-17 F-05-04
# hardening: the ok verdict is anchored to the file's first-line top-level "ok" field
# (a token buried in detail can never flip it), and a DIRECTORY where a status file
# should be is a read error (FAIL) — never the benign opt-in-absent WARN. Both match
# what GET /api/v1/ops/backup-status reports for the same inputs.
#
# FRESHNESS WINDOW — REUSED CONVENTION, NOT INVENTED: default 172800s = 48h = 2× the
# daily BACKUP_INTERVAL_SECONDS / BACKUP_OFFHOST_INTERVAL_SECONDS, the RUNBOOK
# monitoring-hook rule ("ts older than 2× the dump interval = stale"). Override with
# OPS_FRESHNESS_SECONDS — the SAME env knob and default as the api's
# GET /api/v1/ops/backup-status endpoint (app.core.config ops_freshness_seconds);
# tune both sides together to 2× your actual interval.
# ingest-status (P9-07) reuses this window — a dead cron ages its marker past it and FAILs.
#
# ENV KNOBS (all optional; see .env.example):
#   OPS_STATUS_DIR            read the status files from this directory instead of docker
#   OPS_BACKUP_VOLUME         volume name (default threatactors_backup-dumps — compose
#                             project `name: threatactors` + the backup-dumps volume)
#   OPS_INGEST_VOLUME         volume holding last-ingest-status.json (default
#                             threatactors_ingest-status — compose project + volume;
#                             read through the `worker` service at /ingest-status)
#   OPS_FRESHNESS_SECONDS     staleness window (default 172800 = 48h; see above)
#   OPS_DISK_MIN_FREE_PCT     disk-headroom FAIL threshold (default 10 — fails when df's
#                             used capacity ≥ 100 − this, i.e. fewer than N% free;
#                             0 = never fail the disk check; no leading zeros — KI-021)
#   OPS_DISK_TARGET           df target override (default resolution: docker's root dir
#                             when host-visible (Linux); else /System/Volumes/Data on
#                             macOS Docker Desktop — the DATA volume, where the VM disk
#                             image under ~/Library lives; df of / would report the
#                             sealed System volume's misleading capacity); else $HOME)
#   OPS_CERT_MIN_DAYS         cert-expiry FAIL threshold (default 14)
#   OPS_CERT_HOST/PORT/SNI    edge endpoint to probe (default 127.0.0.1:443, no SNI)
#   OPS_API_BASE              healthz/readyz base URL (default http://127.0.0.1:8000)
#
# DISK-HEADROOM CHOICE (documented per dispatch): df of the docker-data filesystem, NOT
# `docker system df` — system df reports reclaimable image/container sizes, which says
# nothing about whether the disk holding the DUMPS will fill. The df target is the
# filesystem that actually backs /var/lib/docker (Linux) or Docker's VM disk image
# (the DATA volume on Docker Desktop — see OPS_DISK_TARGET above).
#
# SECURITY: the redis probe runs INSIDE the redis container (`docker compose exec -T
# redis redis-cli --no-auth-warning ttl arq:queue:health-check`), which already carries
# REDISCLI_AUTH from the compose environment — the password is NEVER on a host command
# line or in this script's output (AGENTS.md §6). No secret is echoed anywhere.
#
# POSIX sh only (#!/bin/sh), matching scheduled-backup.sh / offhost-replicate.sh /
# verify-backup.sh. Deliberate deviation from their `set -eu`: this script's whole job
# is turning failing probes into verdicts, so it runs under `set -u` and guards every
# fallible command explicitly — `-e` would abort the summary at the first failed probe.
set -u

usage() {
  sed -n '2,66p' "$0" | sed 's/^# \{0,1\}//'
}
case "${1:-}" in
  -h | --help)
    usage
    exit 0
    ;;
esac

REPO_ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$REPO_ROOT" || exit 1

# --- knobs: defaults are the documented convention; misconfigurations warn loudly and
# fall back (KI-021 discipline: a typo'd knob must never crash the summary nor silently
# change a threshold — leading-zero values are rejected like the backup scripts do).
warn_default() {
  echo "ops-status: WARNING — $1='$2' invalid; using default '$3'" >&2
}

OPS_FRESHNESS_SECONDS=${OPS_FRESHNESS_SECONDS:-172800}
case "$OPS_FRESHNESS_SECONDS" in
  '' | *[!0-9]* | 0*) warn_default OPS_FRESHNESS_SECONDS "$OPS_FRESHNESS_SECONDS" 172800; OPS_FRESHNESS_SECONDS=172800 ;;
esac

OPS_DISK_MIN_FREE_PCT=${OPS_DISK_MIN_FREE_PCT:-10}
case "$OPS_DISK_MIN_FREE_PCT" in
  '' | *[!0-9]*) warn_default OPS_DISK_MIN_FREE_PCT "$OPS_DISK_MIN_FREE_PCT" 10; OPS_DISK_MIN_FREE_PCT=10 ;;
  0) ;;  # QA-17 F-05-01: unlike the other knobs, 0 is LEGITIMATE here — "never fail
         # the disk check". The guard below must not reject it (pattern order matters).
  0*) warn_default OPS_DISK_MIN_FREE_PCT "$OPS_DISK_MIN_FREE_PCT" 10; OPS_DISK_MIN_FREE_PCT=10 ;;  # KI-021: leading zero = octal-misparse hazard ("08" is fatal, "010" silently becomes 8)
esac
[ "$OPS_DISK_MIN_FREE_PCT" -le 100 ] || {
  warn_default OPS_DISK_MIN_FREE_PCT "$OPS_DISK_MIN_FREE_PCT" 10
  OPS_DISK_MIN_FREE_PCT=10
}

OPS_CERT_MIN_DAYS=${OPS_CERT_MIN_DAYS:-14}
case "$OPS_CERT_MIN_DAYS" in
  '' | *[!0-9]* | 0*) warn_default OPS_CERT_MIN_DAYS "$OPS_CERT_MIN_DAYS" 14; OPS_CERT_MIN_DAYS=14 ;;
esac

OPS_API_BASE=${OPS_API_BASE:-http://127.0.0.1:8000}
OPS_CERT_HOST=${OPS_CERT_HOST:-127.0.0.1}
OPS_CERT_PORT=${OPS_CERT_PORT:-443}
OPS_CERT_SNI=${OPS_CERT_SNI:-}
OPS_BACKUP_VOLUME=${OPS_BACKUP_VOLUME:-threatactors_backup-dumps}
# P9-07: the scheduled-ingestion status volume — separate from the backup-specific
# backup-dumps volume by design (the worker writes, this script reads).
OPS_INGEST_VOLUME=${OPS_INGEST_VOLUME:-threatactors_ingest-status}
OPS_STATUS_DIR=${OPS_STATUS_DIR:-}
OPS_DISK_TARGET=${OPS_DISK_TARGET:-}

DRILL_FILE=last-drill-status.json
COPY_FILE=last-copy-status.json
INGEST_FILE=last-ingest-status.json
HEALTH_KEY=arq:queue:health-check

N_PASS=0
N_WARN=0
N_FAIL=0

emit() { # $1=signal  $2=PASS|WARN|FAIL  $3=detail — ONE grep-able line per signal
  printf '%s %s %s\n' "$1" "$2" "$3"
  case "$2" in
    PASS) N_PASS=$((N_PASS + 1)) ;;
    WARN) N_WARN=$((N_WARN + 1)) ;;
    FAIL) N_FAIL=$((N_FAIL + 1)) ;;
  esac
}

# --- date portability: GNU (Linux) first, BSD (macOS) fallback. Both quiet on failure.
epoch_of_iso() { # $1=ISO-8601 UTC ts → epoch seconds on stdout; empty when unparseable
  [ -n "${1:-}" ] || return 1
  if e=$(date -u -d "$1" +%s 2>/dev/null); then
    printf '%s' "$e"
    return 0
  fi
  if e=$(date -u -j -f '%Y-%m-%dT%H:%M:%SZ' "$1" +%s 2>/dev/null); then
    printf '%s' "$e"
    return 0
  fi
  return 1
}

fmt_window() { # humanise the freshness window
  w=$OPS_FRESHNESS_SECONDS
  if [ $((w % 3600)) -eq 0 ]; then
    printf '%dh' "$((w / 3600))"
  elif [ $((w % 60)) -eq 0 ]; then
    printf '%dm' "$((w / 60))"
  else
    printf '%ss' "$w"
  fi
}

fmt_age() { # $1=age seconds → compact human age
  a=$1
  if [ "$a" -ge 86400 ]; then
    printf '%dd%dh' "$((a / 86400))" "$(((a % 86400) / 3600))"
  elif [ "$a" -ge 3600 ]; then
    printf '%dh%dm' "$((a / 3600))" "$(((a % 3600) / 60))"
  else
    printf '%dm' "$((a / 60))"
  fi
}

# --- status-file reading (RUNBOOK hook patterns, in order — see header).
# Sets STATUS_STATE=present|absent|error and STATUS_CONTENT.
read_status_file() { # $1=filename
  STATUS_STATE=error
  STATUS_CONTENT=
  name=$1

  if [ -n "$OPS_STATUS_DIR" ]; then
    p="$OPS_STATUS_DIR/$name"
    if [ -f "$p" ]; then
      if STATUS_CONTENT=$(cat "$p" 2>/dev/null); then
        STATUS_STATE=present
      fi
    elif [ -d "$p" ]; then
      # QA-17 F-05-04(1): a DIRECTORY where a status file should be is a read error —
      # never the benign opt-in-absent WARN (the endpoint maps IsADirectoryError to
      # `failed`; the script must not diverge from it).
      STATUS_STATE=error
    else
      STATUS_STATE=absent
    fi
    return
  fi

  # (2) host-side mountpoint fast path — the RUNBOOK off-host copy hook.
  mp=$(docker volume inspect "$OPS_BACKUP_VOLUME" --format '{{.Mountpoint}}' 2>/dev/null) || mp=
  if [ -n "$mp" ] && [ -r "$mp/$name" ]; then
    if STATUS_CONTENT=$(cat "$mp/$name" 2>/dev/null); then
      STATUS_STATE=present
      return
    fi
  fi

  # (3) one-off container read — the RUNBOOK drill-hook pattern (the only path that
  # works on Docker Desktop, where the mountpoint is inside the VM). Exit 42 = the
  # file is genuinely absent in the volume; exit 43 = a DIRECTORY sits where the file
  # should be (QA-17 F-05-04(1) — a read error, not the benign absent case); anything
  # else is a read/docker failure. All non-42/0 failures must FAIL loudly — never
  # masquerade as the benign opt-in-absent case.
  if out=$(docker compose run --rm --no-deps backups sh -c \
    "if [ -f /dumps/$name ]; then cat /dumps/$name; elif [ -d /dumps/$name ]; then exit 43; else exit 42; fi" 2>/dev/null); then
    STATUS_CONTENT=$out
    STATUS_STATE=present
  else
    rc=$?
    # rc 42 ⇒ absent; every other failure (incl. 43 = directory-where-file-should-be)
    # leaves STATUS_STATE at its initial `error`.
    if [ "$rc" -eq 42 ]; then
      STATUS_STATE=absent
    fi
  fi
}

leg_verdict() { # $1=signal  $2=filename  $3=leg label (drill|copy)
  read_status_file "$2"
  case "$STATUS_STATE" in
    absent)
      emit "$1" WARN "$3 status file absent — $3 profile not running (opt-in)"
      return
      ;;
    error)
      emit "$1" FAIL "cannot read $2 from the backup volume (docker/volume read failed; set OPS_STATUS_DIR to override)"
      return
      ;;
  esac

  content=$STATUS_CONTENT
  if [ -z "$(printf '%s' "$content" | tr -d '[:space:]')" ]; then
    emit "$1" FAIL "$2 is empty — status file malformed"
    return
  fi
  # QA-17 F-05-04(2): the verdict must come from the file's ACTUAL top-level ok field,
  # not from an `"ok": true` token anywhere in the content (a tampered/corrupt file
  # could otherwise mask a failed leg). The producers' fixed byte-shape
  # (printf '{"ok": %s, "ts": ...') puts ok at the head of the FIRST line, so anchor
  # both checks to that position.
  first_line=$(printf '%s' "$content" | head -n 1)
  if ! printf '%s' "$first_line" | grep -Eq '"ok"[[:space:]]*:'; then
    emit "$1" FAIL "$2 is not a status file (no ok field) — malformed"
    return
  fi
  detail=$(printf '%s' "$content" | sed -n 's/.*"detail"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)
  if ! printf '%s' "$first_line" | grep -Eq '^[[:space:]]*\{[[:space:]]*"ok"[[:space:]]*:[[:space:]]*true'; then
    emit "$1" FAIL "last $3 run NOT ok — ${detail:-no detail recorded}"
    return
  fi
  ts=$(printf '%s' "$content" | sed -n 's/.*"ts"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)
  if ! ts_epoch=$(epoch_of_iso "$ts"); then
    emit "$1" FAIL "$2 has an unparseable ts ('$ts') — malformed"
    return
  fi
  now_epoch=$(date +%s)
  age=$((now_epoch - ts_epoch))
  if [ "$age" -gt "$OPS_FRESHNESS_SECONDS" ]; then
    emit "$1" FAIL "last $3 run stale — ts=$ts is $(fmt_age "$age") old, beyond the $(fmt_window) window (2× interval convention)"
  else
    emit "$1" PASS "last $3 ok — ts=$ts ($(fmt_age "$age") old)"
  fi
}

# --- P9-07 ingest-status leg (ADDITIVE — the QA-17-hardened reader/verdict above stay
# untouched for the backup legs; this is a deliberate parallel, not a refactor).
# Same three-step read as read_status_file, against the INGEST surface: the
# OPS_INGEST_VOLUME volume, read through the `worker` service (the writer — always on
# in the base stack, no profile) at /ingest-status. Same exit-code discipline:
# 42 = genuinely absent (WARN), 43 = directory-where-file-should-be (read error),
# anything else = read/docker failure (FAIL — never masked as the benign case).
read_ingest_status_file() { # $1=filename
  STATUS_STATE=error
  STATUS_CONTENT=
  name=$1

  if [ -n "$OPS_STATUS_DIR" ]; then
    p="$OPS_STATUS_DIR/$name"
    if [ -f "$p" ]; then
      if STATUS_CONTENT=$(cat "$p" 2>/dev/null); then
        STATUS_STATE=present
      fi
    elif [ -d "$p" ]; then
      STATUS_STATE=error
    else
      STATUS_STATE=absent
    fi
    return
  fi

  # (2) host-side mountpoint fast path (Linux hosts) — the RUNBOOK off-host copy hook.
  mp=$(docker volume inspect "$OPS_INGEST_VOLUME" --format '{{.Mountpoint}}' 2>/dev/null) || mp=
  if [ -n "$mp" ] && [ -r "$mp/$name" ]; then
    if STATUS_CONTENT=$(cat "$mp/$name" 2>/dev/null); then
      STATUS_STATE=present
      return
    fi
  fi

  # (3) one-off container read through the worker service (Docker Desktop posture —
  # the mountpoint lives inside the VM and is NOT host-readable).
  if out=$(docker compose run --rm --no-deps worker sh -c \
    "if [ -f /ingest-status/$name ]; then cat /ingest-status/$name; elif [ -d /ingest-status/$name ]; then exit 43; else exit 42; fi" 2>/dev/null); then
    STATUS_CONTENT=$out
    STATUS_STATE=present
  else
    rc=$?
    if [ "$rc" -eq 42 ]; then
      STATUS_STATE=absent
    fi
  fi
}

ingest_verdict() { # $1 unused — the ingest leg is one fixed file; parsing discipline
                  # mirrors leg_verdict (first-line anchored ok, F-05-04 hardening).
  read_ingest_status_file "$INGEST_FILE"
  case "$STATUS_STATE" in
    absent)
      emit ingest-status WARN "ingest status file absent — ingest not configured/running (opt-in)"
      return
      ;;
    error)
      emit ingest-status FAIL "cannot read $INGEST_FILE from the ingest volume (docker/volume read failed; set OPS_STATUS_DIR to override)"
      return
      ;;
  esac

  content=$STATUS_CONTENT
  if [ -z "$(printf '%s' "$content" | tr -d '[:space:]')" ]; then
    emit ingest-status FAIL "$INGEST_FILE is empty — status file malformed"
    return
  fi
  first_line=$(printf '%s' "$content" | head -n 1)
  if ! printf '%s' "$first_line" | grep -Eq '"ok"[[:space:]]*:'; then
    emit ingest-status FAIL "$INGEST_FILE is not a status file (no ok field) — malformed"
    return
  fi
  detail=$(printf '%s' "$content" | sed -n 's/.*"detail"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)
  if ! printf '%s' "$first_line" | grep -Eq '^[[:space:]]*\{[[:space:]]*"ok"[[:space:]]*:[[:space:]]*true'; then
    emit ingest-status FAIL "last ingest run NOT ok — ${detail:-no detail recorded}"
    return
  fi
  ts=$(printf '%s' "$content" | sed -n 's/.*"ts"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)
  if ! ts_epoch=$(epoch_of_iso "$ts"); then
    emit ingest-status FAIL "$INGEST_FILE has an unparseable ts ('$ts') — malformed"
    return
  fi
  now_epoch=$(date +%s)
  age=$((now_epoch - ts_epoch))
  if [ "$age" -gt "$OPS_FRESHNESS_SECONDS" ]; then
    emit ingest-status FAIL "last ingest run stale — ts=$ts is $(fmt_age "$age") old, beyond the $(fmt_window) window (dead cron or ingestion stopped)"
  else
    emit ingest-status PASS "last ingest ok — ts=$ts ($(fmt_age "$age") old)"
  fi
}

# --- disk headroom: df of the filesystem backing docker's data (choice documented in header)
disk_verdict() {
  target=$OPS_DISK_TARGET
  if [ -z "$target" ]; then
    droot=$(docker info --format '{{.DockerRootDir}}' 2>/dev/null) || droot=
    if [ -n "$droot" ] && [ -d "$droot" ]; then
      # Linux host: the filesystem that actually backs /var/lib/docker.
      target=$droot
    elif [ -d /System/Volumes/Data ]; then
      # macOS Docker Desktop: the VM disk image (Docker.raw) lives under the user's
      # home on the DATA volume. df of / would report the sealed System volume's
      # capacity — misleading on APFS (verified live 2026-12-17: / showed 16% used
      # while the Data volume holding Docker.raw was 93% used).
      target=/System/Volumes/Data
    else
      # Last resort: the invoking user's filesystem.
      target=${HOME:-/}
    fi
  fi
  dfline=$(df -P "$target" 2>/dev/null | awk 'NR==2')
  if [ -z "$dfline" ]; then
    emit disk-headroom FAIL "cannot read disk headroom (df failed on '$target')"
    return
  fi
  cap=$(printf '%s\n' "$dfline" | awk '{gsub(/%/, "", $5); print $5}')
  case "$cap" in
    '' | *[!0-9]*)
      emit disk-headroom FAIL "unparseable df output for '$target'"
      return
      ;;
  esac
  free=$((100 - cap))
  if [ "$cap" -ge $((100 - OPS_DISK_MIN_FREE_PCT)) ]; then
    emit disk-headroom FAIL "disk headroom low — ${free}% free on $target (fails below ${OPS_DISK_MIN_FREE_PCT}% free)"
  else
    emit disk-headroom PASS "disk headroom ok — ${free}% free on $target (fails below ${OPS_DISK_MIN_FREE_PCT}% free)"
  fi
}

# --- cert expiry: ONLY when the prod overlay's edge is actually running. Detection:
# the merged compose surface lists a RUNNING `proxy` service. Dev/no overlay ⇒ WARN
# (opt-in posture), never FAIL. Threshold via openssl -checkend (portable, no date math).
cert_verdict() {
  if ! docker compose -f docker-compose.yml -f docker-compose.prod.yml ps \
    --status running --services 2>/dev/null | grep -qx proxy; then
    emit cert-expiry WARN "edge not running (dev/no overlay) — skipped"
    return
  fi
  if [ -n "$OPS_CERT_SNI" ]; then
    pem=$(openssl s_client -connect "$OPS_CERT_HOST:$OPS_CERT_PORT" -servername "$OPS_CERT_SNI" \
      </dev/null 2>/dev/null | openssl x509 2>/dev/null)
  else
    pem=$(openssl s_client -connect "$OPS_CERT_HOST:$OPS_CERT_PORT" \
      </dev/null 2>/dev/null | openssl x509 2>/dev/null)
  fi
  if [ -z "$pem" ]; then
    emit cert-expiry FAIL "edge is running but serves no usable TLS cert on $OPS_CERT_HOST:$OPS_CERT_PORT"
    return
  fi
  notafter=$(printf '%s\n' "$pem" | openssl x509 -noout -enddate 2>/dev/null | sed 's/^notAfter=//')
  if printf '%s\n' "$pem" | openssl x509 -noout -checkend "$((OPS_CERT_MIN_DAYS * 86400))" >/dev/null 2>&1; then
    emit cert-expiry PASS "cert valid beyond ${OPS_CERT_MIN_DAYS}d (notAfter=${notafter:-unknown})"
  else
    emit cert-expiry FAIL "cert expires within ${OPS_CERT_MIN_DAYS}d (notAfter=${notafter:-unknown}) — renew before relying on it"
  fi
}

# --- worker heartbeat: arq's TTL key. arq sets queue_name + ':health-check' (arq
# constants.health_check_key_suffix; default queue 'arq:queue') via psetex with
# health_check_interval+1 TTL — probed live on the dev stack 2026-12-17 (the compose
# worker healthcheck uses the same key). The redis container carries REDISCLI_AUTH, so
# no password ever touches a host command line.
heartbeat_verdict() {
  hb=$(docker compose exec -T redis redis-cli --no-auth-warning ttl "$HEALTH_KEY" 2>/dev/null)
  rc=$?
  if [ "$rc" -ne 0 ] || [ -z "$hb" ]; then
    emit worker-heartbeat FAIL "redis unreachable — cannot verify worker heartbeat (is the stack up?)"
    return
  fi
  case "$hb" in
    -2)
      emit worker-heartbeat FAIL "worker heartbeat missing — $HEALTH_KEY absent (worker dead or never started)"
      ;;
    -1)
      emit worker-heartbeat WARN "heartbeat key present but WITHOUT TTL (unexpected — arq always sets one); verify the worker manually"
      ;;
    *[!0-9]*)
      emit worker-heartbeat FAIL "redis returned a non-numeric TTL ('$hb') — cannot verify worker heartbeat"
      ;;
    *)
      emit worker-heartbeat PASS "worker heartbeat present — $HEALTH_KEY ttl=${hb}s"
      ;;
  esac
}

# --- healthz/readyz: liveness + readiness of the api surface.
health_verdict() {
  code_h=$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 "$OPS_API_BASE/api/v1/healthz" 2>/dev/null)
  rc_h=$?
  code_r=$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 "$OPS_API_BASE/api/v1/readyz" 2>/dev/null)
  rc_r=$?
  if [ "$rc_h" -ne 0 ] || [ "$rc_r" -ne 0 ] || [ "$code_h" = "000" ] || [ "$code_r" = "000" ]; then
    emit healthz FAIL "api unreachable at $OPS_API_BASE (healthz rc=$rc_h readyz rc=$rc_r)"
  elif [ "$code_h" = "200" ] && [ "$code_r" = "200" ]; then
    emit healthz PASS "healthz=200 readyz=200"
  else
    emit healthz FAIL "healthz=$code_h readyz=$code_r (expected 200/200 — readyz 503 means a dependency is down)"
  fi
}

# --- run ---------------------------------------------------------------------------
printf '# ops-status — one-command ops summary (ADR-028 d4 manual-check posture) — %s\n' \
  "$(date -u +%Y-%m-%dT%H:%M:%SZ)"

leg_verdict drill-status "$DRILL_FILE" drill
leg_verdict copy-status "$COPY_FILE" copy
ingest_verdict
disk_verdict
cert_verdict
heartbeat_verdict
health_verdict

printf 'summary: %d PASS, %d WARN, %d FAIL\n' "$N_PASS" "$N_WARN" "$N_FAIL"
if [ "$N_FAIL" -gt 0 ]; then
  exit 1
fi
exit 0