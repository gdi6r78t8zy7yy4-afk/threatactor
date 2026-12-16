#!/bin/sh
# KI-020 / P8-08: automated pg_dump sidecar (compose `--profile backups`) with a
# post-capture RESTORE DRILL.
#
# Runs INSIDE the pinned postgres image so client and server versions always match —
# same principle as backup-drill.sh. Dumps immediately on start, then every
# BACKUP_INTERVAL_SECONDS (default 86400 = daily), keeping the newest BACKUP_KEEP_COUNT
# dumps (default 14) — each with a sha256 sidecar that is pruned alongside its dump.
# Each dump is staged via mktemp (unique per capture — $$ cannot disambiguate because
# the sidecar container always runs as PID 1; QA-13 F-07) and mv'd into place
# atomically: a killed run can never leave a half-written "backup" that a restore
# would trust, and same-second captures can never silently overwrite each other.
#
# After EVERY successful capture the dump is drilled: verify-backup.sh recomputes the
# checksum, restores it into a scratch database (VERIFY_SCRATCH_DB — marker-guarded:
# the drill refuses any database it did not create) and proves it is a real platform
# database. Failed captures, failed drills and even failed status writes are recorded
# in /dumps/last-drill-status.json {ok, ts, detail} and do not stop the loop (QA-13
# F-08) — an unverified dump still beats no dump, but a silently failing loop is worse
# than either. Residual: an unexpected signal or container-level failure can still
# kill the loop; `restart: unless-stopped` brings it back and the RUNBOOK monitoring
# hook alerts on a missing/stale status file.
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
# KI-021 (QA review 13 F-10, folded by P9-04): a value with a LEADING ZERO ("08", "014",
# "0078") used to pass the old "contains a nonzero digit" check and then reach
# $((KEEP + 1)), where busybox-ash parses leading zeros as OCTAL — "08"/"09"/"0078" are
# fatal arithmetic syntax errors that abort the prune subshell silently (nothing deleted,
# but pruning silently skipped), and "014" over-prunes as octal 12. The case below therefore
# rejects any value starting with '0': a keep count is valid only as ^[1-9][0-9]*$ (no sign,
# no leading zero), so arithmetic only ever sees clean decimal integers.
PRUNE=0
case "$KEEP" in
  '' ) ;;              # empty: invalid
  *[!0-9]* ) ;;        # contains a non-digit (covers -1, abc, +1): invalid
  0* ) ;;              # KI-021: leading zero — octal-misparse hazard; invalid
  * ) PRUNE=1 ;;       # ^[1-9][0-9]*$ — clean positive integer, safe for arithmetic
esac
if [ "$PRUNE" = 0 ]; then
  echo "backup: WARNING — BACKUP_KEEP_COUNT='${KEEP}' is not a positive integer (no sign, no leading zeros — KI-021); pruning disabled for this run (default 14). Dumps are kept, never deleted, on a misconfigured keep count." >&2
fi
STATUS="/dumps/last-drill-status.json"
mkdir -p /dumps

# The status file must ALWAYS parse with json.loads, regardless of what PGDATABASE
# contains (F-04, QA review 13): keep only printable ASCII — that strips JSON-hostile
# control characters AND every non-ASCII byte, so the head -c truncation below can
# never split a multi-byte sequence either. Fidelity loss in the detail string is
# acceptable for a status marker.
json_safe() {
  printf '%s' "$1" | tr -d '"\\' | LC_ALL=C tr -d '\001-\037\177\200-\377' | head -c 300
}

# Atomic status write (same staging philosophy as the dumps themselves).
# F-08 (QA review 13): a status-write failure must NEVER kill the loop — under
# set -eu an unguarded printf/mv on a full or read-only /dumps would exit the script
# before any status is recorded. Warn loudly instead; the monitoring hook alerts on a
# missing/stale status file either way.
write_status() { # $1=ok(true|false)  $2=detail
  tmp="${STATUS}.tmp"
  if printf '{"ok": %s, "ts": "%s", "detail": "%s"}\n' \
      "$1" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$(json_safe "$2")" >"$tmp"; then
    mv "$tmp" "$STATUS" \
      || echo "backup: WARNING — could not publish status file to ${STATUS} (is /dumps full or read-only?)" >&2
  else
    echo "backup: WARNING — could not stage status file in /dumps (is it full or read-only?)" >&2
  fi
}

iterate() {
  ts=$(date -u +%Y%m%dT%H%M%SZ)
  captured=0
  # F-07 (QA review 13): second-granularity filenames let same-second captures mv over
  # each other silently. Every capture gets a mktemp-unique staging name whose random
  # suffix also lands in the final filename — no two captures can ever collide, and
  # concurrent sidecars cannot corrupt each other's staging file.
  # PGHOST/PGPORT/PGUSER/PGPASSWORD come from the service environment.
  if tmp=$(mktemp "/dumps/.p808-${ts}.XXXXXX"); then
    out="/dumps/${DB}-${ts}-${tmp##*.}.dump"
    if pg_dump --format=custom --file="$tmp"; then
      # F-08: a failed install must not kill the loop — route into the failed path.
      if mv "$tmp" "$out"; then
        captured=1
        echo "backup: wrote ${out} ($(wc -c <"$out") bytes)"
      else
        rm -f "$tmp"
        echo "backup: FAILED for ${DB} — staged dump could not be installed into /dumps; keeping prior dumps" >&2
        write_status false "capture failed for ${DB} (staged dump could not be moved into /dumps) - prior dumps kept"
      fi
    else
      rm -f "$tmp"
      echo "backup: FAILED for ${DB} — keeping prior dumps, retrying next interval" >&2
      write_status false "capture failed for ${DB} (pg_dump error) - no drill this iteration; prior dumps kept"
    fi
  else
    echo "backup: FAILED for ${DB} — cannot stage a dump in /dumps (full or read-only?); keeping prior dumps" >&2
    write_status false "capture failed for ${DB} (cannot stage dump in /dumps) - prior dumps kept"
  fi

  if [ "$captured" = 1 ]; then
    # Checksum sidecar — the drill's integrity gate (standard sha256sum format).
    if sum=$(sha256sum "$out"); then
      # F-08: sidecar write failures must not kill the loop either; without a sidecar
      # the drill cannot run, so record the failure and keep the dump unverified.
      if printf '%s\n' "$sum" >"${out}.sha256.tmp" && mv "${out}.sha256.tmp" "${out}.sha256"; then
        echo "backup: checksum ${sum%% *}"
        # Restore drill: checksum-first verify + platform proof (verify-backup.sh output
        # flows through, so "verify-backup: OK" / its failure reason land in the logs).
        if sh /ops/verify-backup.sh "$out" "$SCRATCH"; then
          # P9-04: mark this dump VERIFIED so the off-host replicator (offhost-replicate.sh)
          # only ever copies dumps this drill proved restorable — a failed-verify dump never
          # gets a marker, so it is never replicated and never reported as a good off-host
          # copy. Staged atomically like every other write; a marker-write failure is loud but
          # non-fatal (the dump stays verified-locally; the replicator simply skips it).
          if printf 'verified %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" >"${out}.verified.tmp" \
             && mv "${out}.verified.tmp" "${out}.verified"; then
            echo "backup: marked ${out}.verified (off-host replication eligible)"
          else
            rm -f "${out}.verified.tmp"
            echo "backup: WARNING — could not write the verified marker for ${out}; the off-host replicator will skip this dump" >&2
          fi
          write_status true "capture ${out} verified - checksum match, clean restore into ${SCRATCH}, platform proof passed"
        else
          echo "VERIFY FAILED for ${out} — dump is not verified restorable; see verify-backup output above" >&2
          write_status false "drill failed for ${out} - capture kept, restore not proven; investigate before trusting this dump"
        fi
      else
        rm -f "${out}.sha256.tmp"
        echo "VERIFY FAILED for ${out} — could not write the checksum sidecar; integrity cannot be established" >&2
        write_status false "checksum sidecar unwritable for ${out} - dump kept unverified"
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
      rm -f "$old" "${old}.sha256" "${old}.verified" && echo "backup: pruned ${old}"
    done
    # F-06 (QA review 13): reap sidecars whose dump is gone — the count-based prune
    # iterated *.dump only, so an orphan .sha256 (dump removed externally) survived
    # forever and "would poison any checksum sweep". Only ever deletes .sha256,
    # never a .dump. Gated like count-pruning: an invalid KEEP disables all deletion.
    # P9-04: the .verified marker is reaped the same way (its dump gone => orphan).
    for side in /dumps/*.sha256 /dumps/*.verified; do
      [ -e "$side" ] || continue
      case "$side" in
        *.sha256)   dump="${side%.sha256}" ;;
        *.verified) dump="${side%.verified}" ;;
        *)          continue ;;
      esac
      [ -f "$dump" ] && continue
      if rm -f "$side"; then echo "backup: reaped orphan ${side}"; fi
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
