#!/usr/bin/env bash
# P7-03 backup/restore drill — proves backups are RESTORABLE, not just producible.
#
#   scripts/backup-drill.sh [SOURCE_DB] [TARGET_DB]
#
# Full drill: pg_dump (custom format) of SOURCE_DB → fresh TARGET_DB (dropped if it
# exists) via pg_restore --no-owner → per-table row-count + md5 checksum comparison.
# Any mismatch exits non-zero with the offending tables on stderr.
#
# Env knobs:
#   SKIP_DUMP=1    skip dump/restore and re-verify an existing SOURCE/TARGET pair
#                  (also what tests/test_backup_drill.py uses to prove tamper detection)
#   KEEP_DUMP=1    keep the dump file (printed path) instead of deleting it
#   DROP_AFTER=1   drop TARGET_DB after a successful drill (CI hygiene)
#
# Runs against the live compose Postgres via `docker compose exec` so client and server
# versions always match. Checksums hash full-row text in row-text order: physical row
# layout may differ between source and restore, values must not.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
if [[ -f .env ]]; then set -a; . ./.env; set +a; fi

SRC_DB="${1:-${POSTGRES_DB:?POSTGRES_DB not set (add it to .env or pass as arg)}}"
TGT_DB="${2:-${SRC_DB}_drill}"
PGUSER_="${POSTGRES_USER:?POSTGRES_USER not set}"
COMPOSE=(docker compose)

fail() { echo "backup-drill: FAILED — $*" >&2; exit 1; }

[[ -n "${SKIP_DUMP:-}" ]] || command -v docker >/dev/null || fail "docker not available"

psql_at() { # db, sql → tab-free aligned output (NOTICEs suppressed: DROP IF EXISTS is chatty)
  "${COMPOSE[@]}" exec -T -e PGOPTIONS="-c client_min_messages=warning" postgres \
    psql -U "$PGUSER_" -d "$1" -Atc "$2"
}

# One UNION-ALL query over the given table list: per-table count + md5 of ordered full-row text.
build_compare_sql() {
  local t q=""
  while IFS= read -r t; do
    if [[ -n $q ]]; then q="$q UNION ALL "; fi
    # NOTE: multi-line `q="a" \ "b"` is NOT concatenation — the assignment ends at the first
    # word and the rest becomes a command. Keep each append on one logical line.
    q="${q}SELECT '${t}' AS tbl, count(*)::text AS cnt, coalesce(md5(string_agg(${t}::text, ',' ORDER BY ${t}::text)),'EMPTY') AS sum FROM ${t} ${t}"
  done <<< "$1"
  printf '%s' "$q"
}

compare() {
  local tables sql a b n_exp n_a
  tables=$(psql_at "$SRC_DB" "SELECT tablename FROM pg_tables WHERE schemaname='public' ORDER BY 1") \
    || fail "cannot list tables in $SRC_DB"
  [[ -n $tables ]] || fail "no public tables in $SRC_DB — wrong database?"
  n_exp=$(wc -l <<<"$tables" | tr -d ' ')
  sql=$(build_compare_sql "$tables")
  a=$(psql_at "$SRC_DB" "$sql" | sort) || fail "compare query failed on $SRC_DB"
  # UNION ALL output order is planner-dependent — both sides MUST be sorted or identical
  # data diffs spuriously (observed: unsorted target vs sorted source flagged every row).
  b=$(psql_at "$TGT_DB" "$sql" | sort) || fail "compare query failed on $TGT_DB (restore incomplete?)"
  # Collapse guard: one result row per table, or the comparison itself is broken —
  # a silent collapse here once reported "MATCH" over a malformed UNION. Never trust fewer.
  n_a=$(printf '%s\n' "$a" | wc -l | tr -d ' ')
  [[ $n_a == "$n_exp" ]] || fail "compare query returned ${n_a} rows for ${n_exp} tables — comparison collapsed"
  if [[ $a != $b ]]; then
    echo "backup-drill: integrity mismatch — table|rows|checksum diffs:" >&2
    diff <(printf '%s\n' "$a") <(printf '%s\n' "$b") >&2 || true
    fail "source and restored copy differ"
  fi
  local nrows
  nrows=$(awk -F'|' '{s+=$2} END {print s}' <<<"$a")
  echo "CHECKSUMS MATCH (${n_exp} tables, ${nrows:-0} rows verified)"
}

DUMP=""
cleanup() { [[ -z $DUMP || -n "${KEEP_DUMP:-}" ]] || rm -f "$DUMP"; }
trap cleanup EXIT

if [[ -z "${SKIP_DUMP:-}" ]]; then
  echo "backup-drill: source=${SRC_DB} target=${TGT_DB}"
  DUMP=$(mktemp "${TMPDIR:-/tmp}/threatactors-backup.XXXXXX.dump")
  "${COMPOSE[@]}" exec -T postgres pg_dump -U "$PGUSER_" -d "$SRC_DB" --format=custom >"$DUMP" \
    || fail "pg_dump of $SRC_DB failed"
  echo "dumped $(wc -c <"$DUMP" | tr -d ' ') bytes (custom format)"

  # FORCE: PG16 drops even with live connections — a drill must not hang on a stray session.
  # Separate -c calls: multi-statement psql -c runs as one transaction, and CREATE DATABASE
  # cannot execute inside one.
  psql_at postgres "DROP DATABASE IF EXISTS ${TGT_DB} WITH (FORCE);" >/dev/null \
    || fail "cannot drop stale target database $TGT_DB"
  psql_at postgres "CREATE DATABASE ${TGT_DB} OWNER ${PGUSER_};" >/dev/null \
    || fail "cannot create target database $TGT_DB"

  "${COMPOSE[@]}" exec -T postgres pg_restore -U "$PGUSER_" -d "$TGT_DB" --no-owner <"$DUMP" \
    || fail "pg_restore into $TGT_DB failed"
  echo "restored into ${TGT_DB}"
else
  echo "backup-drill: SKIP_DUMP=1 — re-verifying existing pair source=${SRC_DB} target=${TGT_DB}"
fi

compare

[[ -n "${DROP_AFTER:-}" ]] && psql_at postgres "DROP DATABASE IF EXISTS ${TGT_DB} WITH (FORCE);" >/dev/null \
  && echo "dropped drill target"
[[ -n "${KEEP_DUMP:-}" && -n $DUMP ]] && echo "dump kept at: ${DUMP}"
echo "backup-drill: OK"
