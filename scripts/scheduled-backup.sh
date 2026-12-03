#!/bin/sh
# KI-020: automated pg_dump sidecar (compose `--profile backups`).
#
# Runs INSIDE the pinned postgres image so client and server versions always match —
# same principle as backup-drill.sh. Dumps immediately on start, then every
# BACKUP_INTERVAL_SECONDS (default 86400 = daily), keeping the newest BACKUP_KEEP_COUNT
# dumps (default 14). Each dump is staged to a temp file and mv'd into place atomically:
# a killed run can never leave a half-written "backup" that a restore would trust.
#
# Honest scope: this automates CAPTURE only. Restore verification stays on-demand via
# scripts/backup-drill.sh, and off-host copies remain an operator responsibility —
# /dumps is a local volume; a disk loss takes source and dumps together.
set -eu

INTERVAL="${BACKUP_INTERVAL_SECONDS:-86400}"
KEEP="${BACKUP_KEEP_COUNT:-14}"
DB="${PGDATABASE:?PGDATABASE must be set}"
mkdir -p /dumps

while :; do
  ts=$(date -u +%Y%m%dT%H%M%SZ)
  out="/dumps/${DB}-${ts}.dump"
  tmp="${out}.partial"
  # PGHOST/PGPORT/PGUSER/PGPASSWORD come from the service environment.
  if pg_dump --format=custom --file="$tmp"; then
    mv "$tmp" "$out"
    echo "backup: wrote ${out} ($(wc -c <"$out") bytes)"
  else
    rm -f "$tmp"
    echo "backup: FAILED for ${DB} — keeping prior dumps, retrying next interval" >&2
  fi
  # Prune by count (newest kept). ls -1t is fine here: filenames are fixed-format UTC.
  ls -1t /dumps/*.dump 2>/dev/null | tail -n +"$((KEEP + 1))" | while read -r old; do
    rm -f "$old" && echo "backup: pruned ${old}"
  done
  sleep "$INTERVAL" &
  wait $!
done
