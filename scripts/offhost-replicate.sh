#!/bin/sh
# P9-04 / ADR-028 decision 3: off-host encrypted replication of VERIFIED backup dumps to
# S3-compatible object storage via restic.
#
# Runs INSIDE the digest-pinned restic container (compose `--profile offhost`). This is the
# off-host leg of the P8-08 backup chain: scheduled-backup.sh captures + checksums + drills
# each dump and, ONLY on a successful drill, drops a <dump>.verified marker. This script
# replicates the newest VERIFIED dump into a restic repository on S3-compatible storage
# (SeaweedFS in the test tier; production S3 — B2/Wasabi/AWS/MinIO — is an endpoint+credentials
# config swap, see RUNBOOK). A dump that failed verification never gets a marker, so it is
# NEVER replicated and NEVER reported as a good off-host copy: the status file only ever
# claims a copy that actually exists.
#
# Every iteration writes /dumps/last-copy-status.json {ok, ts, detail} — the sibling of the
# sidecar's last-drill-status.json (P9-05's ops dashboard reads both):
#   ok=true  — a verified off-host copy exists (newly replicated, or already up to date)
#   ok=false — no verified dump to replicate, or replication failed (NOT a good copy)
#
# restic specifics:
#   - The repository is encrypted with RESTIC_PASSWORD (restic's default encryption). KEY LOSS
#     = REPO LOSS. Rotate with `restic key migrate` (RUNBOOK) — never a silent re-init.
#   - Repository init is idempotent (init-if-absent).
#   - Versioning: each replication adds a snapshot; `restic forget --keep-last
#     BACKUP_OFFHOST_KEEP` bounds the snapshot list and is NEVER allowed below 1. An invalid
#     keep count disables forget entirely with a loud warning — KI-021 discipline, identical to
#     BACKUP_KEEP_COUNT in scheduled-backup.sh: a leading-zero value octal-misparses in shell
#     arithmetic, so any value starting with '0' is rejected up front.
#
# Env knobs:
#   RESTIC_REPOSITORY               restic repo URL, e.g. s3:http://seaweedfs:8333/<bucket>.
#   RESTIC_PASSWORD                 repo password (REQUIRED; :? fail-by-name in compose).
#   AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY   S3 credentials (service env; never echoed).
#   AWS_S3_FORCE_PATH_STYLE / AWS_REGION         S3 backend tuning (service env).
#   BACKUP_OFFHOST_KEEP             snapshots to keep (default 7; positive integer, NO leading
#                                   zeros — KI-021). Invalid -> forget disabled + warning.
#   BACKUP_OFFHOST_INTERVAL_SECONDS sleep between iterations (default 86400 = daily).
#   OFFHOST_PRUNE                   1 = also `restic prune` after forget (reclaims storage;
#                                   default 0 — forget bounds the snapshot list, prune is the
#                                   heavier operation and is run deliberately).
#   RUN_ONCE=1                      one iteration then exit (testing).
set -eu

REPO="${RESTIC_REPOSITORY:?RESTIC_REPOSITORY must be set (e.g. s3:http://seaweedfs:8333/<bucket>)}"
# RESTIC_PASSWORD is :? fail-by-name at compose interpolation; guard again for direct runs so a
# missing repo password fails loudly BY NAME. It is never echoed (key loss = repo loss).
if [ -z "${RESTIC_PASSWORD:-}" ]; then
  echo "offhost: RESTIC_PASSWORD must be set — the restic repository password (key loss = repo loss)" >&2
  exit 1
fi

KEEP_OFFHOST="${BACKUP_OFFHOST_KEEP:-7}"
INTERVAL="${BACKUP_OFFHOST_INTERVAL_SECONDS:-86400}"
PRUNE="${OFFHOST_PRUNE:-0}"
RUN_ONCE="${RUN_ONCE:-}"

# KI-021 discipline (identical parsing to BACKUP_KEEP_COUNT): a leading-zero keep count
# ("08", "014", "0078") octal-misparses in busybox-ash arithmetic — reject any value starting
# with '0'. Only ^[1-9][0-9]*$ (>= 1) enables forget; an invalid value disables forget entirely
# (we never delete snapshots on a misconfigured count) with a loud warning.
FORGET=0
case "$KEEP_OFFHOST" in
  '' ) ;;              # empty: invalid
  *[!0-9]* ) ;;        # contains a non-digit (covers -1, abc, +1): invalid
  0* ) ;;              # KI-021: leading zero — octal-misparse hazard; invalid
  * ) FORGET=1 ;;      # ^[1-9][0-9]*$ — clean positive integer, never below 1
esac
if [ "$FORGET" = 0 ]; then
  echo "offhost: WARNING — BACKUP_OFFHOST_KEEP='${KEEP_OFFHOST}' is not a positive integer (no sign, no leading zeros — KI-021); snapshot forget disabled for this run (default 7). Replication still proceeds; snapshots are kept, never forgotten, on a misconfigured keep count." >&2
fi

STATUS="/dumps/last-copy-status.json"
MARKER="/dumps/.p904-last-replicated"
mkdir -p /dumps

# json_safe / write_status mirror scheduled-backup.sh (QA-13 F-04/F-08): the detail is
# restricted to printable ASCII so the file always parses as JSON, and a status-write failure
# warns loudly instead of killing the loop.
json_safe() {
  printf '%s' "$1" | tr -d '"\\' | LC_ALL=C tr -d '\001-\037\177\200-\377' | head -c 300
}

write_status() { # $1=ok(true|false)  $2=detail
  tmp="${STATUS}.tmp"
  if printf '{"ok": %s, "ts": "%s", "detail": "%s"}\n' \
      "$1" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$(json_safe "$2")" >"$tmp"; then
    mv "$tmp" "$STATUS" \
      || echo "offhost: WARNING — could not publish status file to ${STATUS} (is /dumps full or read-only?)" >&2
  else
    echo "offhost: WARNING — could not stage status file in /dumps (is it full or read-only?)" >&2
  fi
}

iterate() {
  # 1. init-if-absent (idempotent): only initialise when the repository is not there yet.
  if ! restic -r "$REPO" snapshots >/dev/null 2>&1; then
    echo "offhost: initialising restic repository at ${REPO}"
    if ! restic -r "$REPO" init; then
      write_status false "could not initialise the restic repository at ${REPO} - no off-host copy exists"
      return 0
    fi
  fi

  # 2. find the newest VERIFIED dump: a <dump>.verified marker (written by scheduled-backup.sh
  #    ONLY after a successful checksum+restore+platform-proof drill) whose dump still exists
  #    and whose sha256 sidecar still matches. Defense-in-depth: re-check the checksum even
  #    though the marker implies it passed at drill time. Newest first (ls -1t); `|| true`
  #    keeps set -e happy when there are no markers yet.
  newest=""
  for m in $(ls -1t /dumps/*.verified 2>/dev/null || true); do
    d="${m%.verified}"
    [ -f "$d" ] || continue
    [ -f "${d}.sha256" ] || continue
    expected=$(awk '{print $1; exit}' "${d}.sha256")
    actual=$(sha256sum "$d" 2>/dev/null | awk '{print $1}')
    if [ -n "$expected" ] && [ "$expected" = "$actual" ]; then
      newest="$d"
      break
    fi
  done

  if [ -z "$newest" ]; then
    # Nothing verified to copy. NEVER claim a good copy here — the marker gate exists precisely
    # so an unverified/absent dump is never reported as an off-host copy.
    write_status false "no verified dump to replicate - the off-host copy is not current; the sidecar must capture AND drill a dump first"
    return 0
  fi

  # 3. skip if this exact dump is already the off-host copy (avoids duplicate snapshots).
  #    $(cat) strips the trailing newline the marker was written with.
  if [ -f "$MARKER" ] && [ "$(cat "$MARKER" 2>/dev/null)" = "$newest" ]; then
    write_status true "copy is up to date - ${newest} already replicated off-host"
    return 0
  fi

  # 4. replicate the verified dump into the restic repo (encrypted, versioned).
  echo "offhost: replicating ${newest} to ${REPO}"
  if restic -r "$REPO" backup "$newest"; then
    printf '%s\n' "$newest" >"${MARKER}.tmp" \
      && mv "${MARKER}.tmp" "$MARKER" \
      || echo "offhost: WARNING — could not record the last-replicated marker" >&2
    # 5. bound the snapshot list (never below 1 — an invalid count already disabled this).
    if [ "$FORGET" = 1 ]; then
      restic -r "$REPO" forget --keep-last "$KEEP_OFFHOST" \
        || echo "offhost: WARNING — restic forget --keep-last ${KEEP_OFFHOST} failed" >&2
      if [ "$PRUNE" = 1 ]; then
        restic -r "$REPO" prune \
          || echo "offhost: WARNING — restic prune failed" >&2
      fi
    fi
    write_status true "replicated ${newest} to the off-host restic repository - a verified encrypted copy now exists off-host"
  else
    echo "offhost: FAILED to replicate ${newest} — the off-host copy is NOT current" >&2
    write_status false "replication of ${newest} FAILED - the off-host copy is NOT current; investigate before relying on off-host recovery"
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