#!/bin/sh
# KI-020 / P8-08: automated pg_dump sidecar (compose `--profile backups`) with a
# post-capture RESTORE DRILL.
#
# Runs INSIDE the pinned postgres image so client and server versions always match —
# same principle as backup-drill.sh. Dumps immediately on start, then every
# BACKUP_INTERVAL_SECONDS (default 86400 = daily), keeping the newest BACKUP_KEEP_COUNT
# dumps (default 14) — each with a sha256 sidecar that is pruned alongside its dump.
# Each dump is staged to a temp file and mv'd into place atomically: a killed run can
# never leave a half-written "backup" that a restore would trust.
#
# After EVERY successful capture the dump is drilled: verify-backup.sh recomputes the
# checksum, restores it into a scratch database (VERIFY_SCRATCH_DB) and proves it is a
# real platform database. A failed capture or a failed drill is recorded in
# /dumps/last-drill-status.json {ok, ts, detail} and NEVER stops the loop — an unverified
# dump still beats no dump, but a silently failing loop is worse than either.
#
# Env knobs:
#   RUN_ONCE=1                 one capture+drill iteration, then exit (testing/CI)
#   VERIFY_SCRATCH_DB          scratch DB for the drill (default threatactors_verify_scratch)
#   BACKUP_INTERVAL_SECONDS    sleep between iterations (default 86400)
#   BACKUP_KEEP_COUNT          dumps to keep (default 14; .sha256 sidecars pruned with them).
#                              Must be a positive integer: an invalid value (non-numeric
#                              or < 1) disables pruning for the run with a loud warning —
#                              a misconfigured keep count never deletes dumps (QA-13 F-03).
#
# Honest scope: /dumps is a local volume — an off-host copy remains operator duty.
set -eu

INTERVAL="${BACKUP_INTERVAL_SECONDS:-86400}"
KEEP="${BACKUP_KEEP_COUNT:-14}"
DB="${PGDATABASE:?PGDATABASE must be set}"
SCRATCH="${VERIFY_SCRATCH_DB:-threatactors_verify_scratch}"
RUN_ONCE="${RUN_ONCE:-}"

# F-03 (QA review 13): validate BACKUP_KEEP_COUNT up front. QA measured 0, -1 and any
# non-numeric string wiping EVERY dump including the fresh one ($((KEEP + 1)) → tail
# -n +0/+1). Invalid → PRUNE stays 0: pruning is skipped entirely this run, with a
# visible warning. The resident sidecar warns and keeps capturing — it must not
# crash-loop on a misconfiguration, and it must never delete backups because of a typo.
PRUNE=0
case "$KEEP" in
  '' | *[!0-9]*) ;;   # empty or non-numeric (covers negatives): invalid
  *[1-9]*) PRUNE=1 ;; # a non-zero digit present → value is >= 1
  *) ;;               # all zeros ("0", "00", ...): invalid
esac
if [ "$PRUNE" = 0 ]; then
  echo "backup: WARNING — BACKUP_KEEP_COUNT='${KEEP}' is not a positive integer; pruning disabled for this run (default 14). Dumps are kept, never deleted, on a misconfigured keep count." >&2
fi
STATUS="/dumps/last-drill-status.json"
mkdir -p /dumps

# Strip JSON-hostile characters and truncate — the status file must always parse.
json_safe() {
  printf '%s' "$1" | tr -d '"\\' | tr -d '\n\r\t' | head -c 300
}

# Atomic status write (same staging philosophy as the dumps themselves).
write_status() { # $1=ok(true|false)  $2=detail
  tmp="${STATUS}.tmp"
  printf '{"ok": %s, "ts": "%s", "detail": "%s"}\n' \
    "$1" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$(json_safe "$2")" >"$tmp"
  mv "$tmp" "$STATUS"
}

iterate() {
  ts=$(date -u +%Y%m%dT%H%M%SZ)
  out="/dumps/${DB}-${ts}.dump"
  tmp="${out}.partial"
  captured=0
  # PGHOST/PGPORT/PGUSER/PGPASSWORD come from the service environment.
  if pg_dump --format=custom --file="$tmp"; then
    mv "$tmp" "$out"
    captured=1
    echo "backup: wrote ${out} ($(wc -c <"$out") bytes)"
  else
    rm -f "$tmp"
    echo "backup: FAILED for ${DB} — keeping prior dumps, retrying next interval" >&2
    write_status false "capture failed for ${DB} (pg_dump error) - no drill this iteration; prior dumps kept"
  fi

  if [ "$captured" = 1 ]; then
    # Checksum sidecar — the drill's integrity gate (standard sha256sum format).
    if sum=$(sha256sum "$out"); then
      printf '%s\n' "$sum" >"${out}.sha256.tmp"
      mv "${out}.sha256.tmp" "${out}.sha256"
      echo "backup: checksum ${sum%% *}"
      # Restore drill: checksum-first verify + platform proof (verify-backup.sh output
      # flows through, so "verify-backup: OK" / its failure reason land in the logs).
      if sh /ops/verify-backup.sh "$out" "$SCRATCH"; then
        write_status true "capture ${out} verified - checksum match, clean restore into ${SCRATCH}, platform proof passed"
      else
        echo "VERIFY FAILED for ${out} — dump is not verified restorable; see verify-backup output above" >&2
        write_status false "drill failed for ${out} - capture kept, restore not proven; investigate before trusting this dump"
      fi
    else
      echo "VERIFY FAILED for ${out} — sha256sum failed; integrity cannot be established" >&2
      write_status false "checksum computation failed for ${out} - dump kept unverified"
    fi
  fi

  # Prune by count (newest kept) — ONLY after a successful capture AND only with a
  # valid keep count (F-03, QA review 13: a failed capture or a misconfigured
  # BACKUP_KEEP_COUNT must never delete dumps — "keeping prior dumps" has to be true
  # exactly when it matters). ls -1t is fine here: filenames are fixed-format UTC.
  # Sidecars go with their dump — an orphaned .sha256 would poison any checksum sweep.
  if [ "$PRUNE" = 1 ] && [ "$captured" = 1 ]; then
    ls -1t /dumps/*.dump 2>/dev/null | tail -n +"$((KEEP + 1))" | while read -r old; do
      rm -f "$old" "${old}.sha256" && echo "backup: pruned ${old}"
    done
  fi
}

while :; do
  iterate
  if [ "$RUN_ONCE" = "1" ]; then
    exit 0
  fi
  sleep "$INTERVAL" &
  wait $!
done
