#!/usr/bin/env bash
# Save all ARTEX state to Google Drive through the rclone remote "gdrive".
# Called from the repository root by .github/workflows/artex-tailnet-runner.yml.
#
# Drive layout:
#   latest/db.sql.gz     PostgreSQL dump: tasks, findings, users, LLM profiles, scope
#   latest/state.tar.zst data/, keys/, skills/ and .env
#   db-history/          the last KEEP_DB database dumps
#   state-history/       the last KEEP_STATE file archives
#   control/             stop marker, console URL pointer, last save error
#
# History copies are written before `latest`, so a failed upload never replaces
# the last good `latest` copy. The script exits non-zero on any upload error.
# The rclone remote comes from RCLONE_CONFIG or the RCLONE_CONFIG_GDRIVE_*
# environment variables set by the workflow (full rclone config or service
# account JSON, plus the root folder id).
set -euo pipefail

BACKUP_DIR="${BACKUP_DIR:-/tmp/artex-backup}"
KEEP_DB="${KEEP_DB:-14}"
KEEP_STATE="${KEEP_STATE:-3}"
SNAP="$BACKUP_DIR/upload"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"

rm -rf "$SNAP"
mkdir -p "$SNAP"

saved=0

# 1) Database dump through the postgres container (no psql client on the host).
if docker compose ps --status running --services 2>/dev/null | grep -qx 'postgres'; then
  docker compose exec -T postgres \
    sh -c 'exec pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB"' | gzip > "$SNAP/db.sql.gz"
  gzip -t "$SNAP/db.sql.gz"
  saved=1
fi

# 2) Files: data/ (traffic index, task files, evidence, transcripts, audit),
#    keys/ (jwt.key, secret.key), skills/ and .env (DB and runner tokens).
#    Containers write some files under data/ as root, so tar runs with sudo.
files=()
for p in data keys skills .env; do
  if [ -e "$p" ]; then
    files+=("$p")
  fi
done
if [ "${#files[@]}" -gt 0 ]; then
  sudo tar -I 'zstd -3 -T0' --numeric-owner -cpf "$SNAP/state.tar.zst" "${files[@]}"
  sudo chown "$(id -u):$(id -g)" "$SNAP/state.tar.zst"
  zstd -tq "$SNAP/state.tar.zst"
  saved=1
fi

if [ "$saved" != 1 ]; then
  echo "Nothing to save yet."
  exit 0
fi

# 3) Database: history first, then latest, then trim old history.
if [ -f "$SNAP/db.sql.gz" ]; then
  rclone copyto --retries 3 "$SNAP/db.sql.gz" "gdrive:db-history/artex-db-$STAMP.sql.gz"
  mapfile -t old < <(rclone lsf --files-only "gdrive:db-history" 2>/dev/null | sort -r | tail -n +$((KEEP_DB + 1)))
  for f in "${old[@]}"; do
    rclone deletefile "gdrive:db-history/$f" || true
  done
  rclone copyto --retries 3 "$SNAP/db.sql.gz" "gdrive:latest/db.sql.gz"
fi

# 4) Files: history first, then latest, then trim old history.
if [ -f "$SNAP/state.tar.zst" ]; then
  rclone copyto --retries 3 "$SNAP/state.tar.zst" "gdrive:state-history/artex-state-$STAMP.tar.zst"
  mapfile -t old < <(rclone lsf --files-only "gdrive:state-history" 2>/dev/null | sort -r | tail -n +$((KEEP_STATE + 1)))
  for f in "${old[@]}"; do
    rclone deletefile "gdrive:state-history/$f" || true
  done
  rclone copyto --retries 3 "$SNAP/state.tar.zst" "gdrive:latest/state.tar.zst"
fi

echo "Saved ARTEX state to Google Drive at $(date -u +%Y-%m-%dT%H:%M:%SZ)."
