#!/bin/sh
# KI-020 / P8-08: restore-drill gate for one backup dump — proves a stored dump is
# RESTORABLE and really belongs to this platform.
#
#   sh /ops/verify-backup.sh <dump_path> <scratch_db>
#
# Checksum FIRST: recompute sha256 of <dump_path> and compare against the sidecar
# <dump_path>.sha256 written by scheduled-backup.sh. A truncated or tampered dump dies
# here — before any database is touched. Then: recreate <scratch_db> idempotently
# (DROP IF EXISTS ... WITH (FORCE) + CREATE), pg_restore the custom-format dump into it,
# and prove the result is a real platform database (alembic_version AND a core table
# present in information_schema.tables). The scratch DB is dropped on every exit path.
#
# Exit 0 only if the checksum matches, the restore is clean and the platform proof
# holds. Any failure prints a reason and exits non-zero — callers (the sidecar) treat
# that as "this dump is not verified" and keep capturing.
#
# Env: PGHOST/PGPORT/PGUSER/PGPASSWORD come from the service environment (never echoed).
#      VERIFY_SCRATCH_DB — scratch DB name when no second argument is given.
set -eu

DUMP="${1:-}"
SCRATCH="${2:-${VERIFY_SCRATCH_DB:-threatactors_verify_scratch}}"

fail() { echo "verify-backup: FAILED — $*" >&2; exit 1; }

[ -n "$DUMP" ] || fail "usage: sh verify-backup.sh <dump_path> <scratch_db>"
# Scratch names are interpolated into DDL — allow identifier-safe characters only.
case "$SCRATCH" in
  "" | *[!A-Za-z0-9_]*) fail "invalid scratch database name: '${SCRATCH}'" ;;
esac
[ "${#SCRATCH}" -le 63 ] || fail "scratch database name too long: '${SCRATCH}'"

[ -f "$DUMP" ] || fail "dump file not found: $DUMP"
[ -f "${DUMP}.sha256" ] || fail "checksum sidecar not found: ${DUMP}.sha256"

# --- 1. checksum gate (BEFORE any database work) ---------------------------------
expected=$(awk '{print $1; exit}' "${DUMP}.sha256")
[ -n "$expected" ] || fail "checksum sidecar unreadable: ${DUMP}.sha256"
actual=$(sha256sum "$DUMP" | awk '{print $1}')
if [ "$actual" != "$expected" ]; then
  fail "checksum mismatch for $DUMP — expected $expected, recomputed $actual (dump truncated or tampered?)"
fi
echo "verify-backup: checksum OK (${actual})"

drop_scratch() {
  PGOPTIONS="-c client_min_messages=warning" \
    psql -X -w -q -d postgres -c "DROP DATABASE IF EXISTS ${SCRATCH} WITH (FORCE)" >/dev/null 2>&1 || true
}
# Hygiene on every exit path (success, deliberate failure, unexpected error).
trap drop_scratch EXIT

# --- 2. recreate the scratch database idempotently --------------------------------
# Separate psql calls: CREATE DATABASE cannot run inside a multi-statement transaction.
# client_min_messages=warning: DROP IF EXISTS "does not exist, skipping" is NOTICE noise.
PGOPTIONS="-c client_min_messages=warning" \
  psql -X -w -q -d postgres -c "DROP DATABASE IF EXISTS ${SCRATCH} WITH (FORCE)" >/dev/null \
  || fail "cannot drop stale scratch database ${SCRATCH}"
PGOPTIONS="-c client_min_messages=warning" \
  psql -X -w -q -d postgres -c "CREATE DATABASE ${SCRATCH}" >/dev/null \
  || fail "cannot create scratch database ${SCRATCH}"

# --- 3. restore --------------------------------------------------------------------
# --no-owner/--no-privileges: the drill proves schema+data restorability, not ACL
# fidelity (backup-drill.sh precedent). Any error is a failed drill — strict.
if ! restore_log=$(pg_restore --no-owner --no-privileges --dbname="$SCRATCH" "$DUMP" 2>&1); then
  echo "verify-backup: pg_restore into ${SCRATCH} failed — last lines:" >&2
  printf '%s\n' "$restore_log" | tail -n 5 >&2
  fail "restore of $DUMP failed"
fi

# --- 4. platform proof --------------------------------------------------------------
# A dump of the wrong (or an empty) database restores cleanly — checksum and restore
# alone cannot tell. Require the migration bookkeeping table AND a core platform table
# before calling the dump verified.
for t in alembic_version threat_actor; do
  n=$(psql -X -w -At -d "$SCRATCH" -c \
    "SELECT count(*) FROM information_schema.tables WHERE table_schema='public' AND table_name='${t}'")
  [ "$n" = "1" ] || fail "restored database is not a platform database — missing public.${t} (wrong database dumped?)"
done

echo "verify-backup: OK (${SCRATCH} restored from ${DUMP}, platform proof passed)"
