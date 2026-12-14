#!/bin/sh
# KI-020 / P8-08: restore-drill gate for one backup dump — proves a stored dump is
# RESTORABLE and really belongs to this platform.
#
#   sh /ops/verify-backup.sh <dump_path> <scratch_db>
#
# Checksum FIRST: recompute sha256 of <dump_path> and compare against the sidecar
# <dump_path>.sha256 written by scheduled-backup.sh. A truncated or tampered dump dies
# here — before any database is touched. Then the IDENTITY GUARD: the scratch database
# must be ABSENT or carry this script's marker table (p808_verify_marker, created right
# after CREATE DATABASE). Any other pre-existing database — the source DB, production,
# anything — is REFUSED loudly and never touched, on ANY code path including the EXIT
# trap. Only then: recreate <scratch_db> (DROP IF EXISTS ... WITH (FORCE) + CREATE +
# marker), pg_restore the custom-format dump into it, and prove the result is a real
# platform database (alembic_version AND a core table in information_schema.tables).
# A marked scratch database is dropped on every exit path; an unmarked one NEVER is.
#
# Exit 0 only if the checksum matches, the restore is clean and the platform proof
# holds. Any failure prints a reason and exits non-zero — callers (the sidecar) treat
# that as "this dump is not verified" and keep capturing.
#
# Env: PGHOST/PGPORT/PGUSER/PGPASSWORD come from the service environment (never echoed).
#      VERIFY_SCRATCH_DB — scratch DB name when no second argument is given. It MUST
#      name a dedicated scratch database; the drill refuses any database it did not
#      create (marker-checked — see the identity guard below).
set -eu

DUMP="${1:-}"
SCRATCH="${2:-${VERIFY_SCRATCH_DB:-threatactors_verify_scratch}}"
MARKER="p808_verify_marker"

fail() { echo "verify-backup: FAILED — $*" >&2; exit 1; }

[ -n "$DUMP" ] || fail "usage: sh verify-backup.sh <dump_path> <scratch_db>"
# Scratch names are interpolated into DDL — allow identifier-safe characters only.
case "$SCRATCH" in
  "" | *[!A-Za-z0-9_]*) fail "invalid scratch database name: '${SCRATCH}'" ;;
esac
[ "${#SCRATCH}" -le 63 ] || fail "scratch database name too long: '${SCRATCH}'"

# --- scratch hygiene (F-02/F-09, QA review 13) -----------------------------------------
# DROP contract: ONLY a database this script created may ever be dropped — i.e. one that
# carries the marker table. Absent → nothing to do. Present-but-unmarked → NOT ours (a
# misconfigured VERIFY_SCRATCH_DB pointing at a live DB): never touch, on ANY path.
# The trap is installed BEFORE the checksum gate, so marked leftovers from a crashed run
# are reaped on every exit path — and unmarked databases survive every path.
drop_scratch() {
  exists=$(psql -X -w -At -d postgres \
    -c "SELECT count(*) FROM pg_database WHERE datname='${SCRATCH}'" 2>/dev/null) || return 0
  [ "$exists" = "1" ] || return 0
  marked=$(psql -X -w -At -d "$SCRATCH" \
    -c "SELECT to_regclass('public.${MARKER}') IS NOT NULL" 2>/dev/null) || return 0
  [ "$marked" = "t" ] || return 0
  PGOPTIONS="-c client_min_messages=warning" \
    psql -X -w -q -d postgres -c "DROP DATABASE IF EXISTS ${SCRATCH} WITH (FORCE)" >/dev/null 2>&1 || true
}
trap drop_scratch EXIT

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

# --- 2. identity guard (F-02, QA review 13) ---------------------------------------------
# The scratch name must be a database THIS script owns: absent (we are about to create
# it) or marked (a leftover from a previous run of this script — reap it). Anything else
# — including the source database or any other live DB — is refused before any DDL runs.
# The probe is read-only, so even a misconfigured live DB is only inspected, never touched.
exists=$(psql -X -w -At -d postgres \
  -c "SELECT count(*) FROM pg_database WHERE datname='${SCRATCH}'")
if [ "$exists" = "1" ]; then
  marked=$(psql -X -w -At -d "$SCRATCH" \
    -c "SELECT to_regclass('public.${MARKER}') IS NOT NULL" 2>/dev/null) || marked=""
  [ "$marked" = "t" ] || fail "refusing to drill into '${SCRATCH}': that database exists and was NOT created by verify-backup.sh (no ${MARKER} marker). VERIFY_SCRATCH_DB must name a dedicated scratch database — pick an unused name."
  # Marked leftover from a previous run of this script → reap it, then proceed.
  PGOPTIONS="-c client_min_messages=warning" \
    psql -X -w -q -d postgres -c "DROP DATABASE IF EXISTS ${SCRATCH} WITH (FORCE)" >/dev/null \
    || fail "cannot drop marked leftover scratch database ${SCRATCH}"
fi

# --- 3. recreate the scratch database idempotently ------------------------------------
# Separate psql calls: CREATE DATABASE cannot run inside a multi-statement transaction.
# client_min_messages=warning: CREATE "already exists, skipping" is NOTICE noise.
PGOPTIONS="-c client_min_messages=warning" \
  psql -X -w -q -d postgres -c "CREATE DATABASE ${SCRATCH}" >/dev/null \
  || fail "cannot create scratch database ${SCRATCH}"
# Mark it IMMEDIATELY: from this point every DROP path (including the EXIT trap) can
# prove the database is the script's own. If marking fails, fail loudly and leave the DB
# for the operator — an unmarked database is never dropped automatically. (Residual: a
# crash in the microseconds between CREATE and marker leaves an unmarked DB that the
# next run will refuse with this same operator-facing message.)
psql -X -w -q -d "$SCRATCH" \
  -c "CREATE TABLE public.${MARKER} (note text)" >/dev/null \
  || fail "created ${SCRATCH} but could not mark it — refusing to leave an unmarked scratch DB behind; drop it manually (DROP DATABASE ${SCRATCH}) or investigate"

# --- 4. restore --------------------------------------------------------------------
# --no-owner/--no-privileges: the drill proves schema+data restorability, not ACL
# fidelity (backup-drill.sh precedent). Any error is a failed drill — strict.
if ! restore_log=$(pg_restore --no-owner --no-privileges --dbname="$SCRATCH" "$DUMP" 2>&1); then
  echo "verify-backup: pg_restore into ${SCRATCH} failed — last lines:" >&2
  printf '%s\n' "$restore_log" | tail -n 5 >&2
  fail "restore of $DUMP failed"
fi

# --- 5. platform proof --------------------------------------------------------------
# A dump of the wrong (or an empty) database restores cleanly — checksum and restore
# alone cannot tell. Require the migration bookkeeping table AND a core platform table
# before calling the dump verified.
for t in alembic_version threat_actor; do
  n=$(psql -X -w -At -d "$SCRATCH" -c \
    "SELECT count(*) FROM information_schema.tables WHERE table_schema='public' AND table_name='${t}'")
  [ "$n" = "1" ] || fail "restored database is not a platform database — missing public.${t} (wrong database dumped?)"
done

echo "verify-backup: OK (${SCRATCH} restored from ${DUMP}, platform proof passed)"