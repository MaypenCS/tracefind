#!/usr/bin/env bash
# TraceFind: make timestamped copies of the public site's SQLite databases.
#
# Usage:  scripts/backup.sh [DATA_DIR] [BACKUP_DIR]
#
#   DATA_DIR    default: $TRACEFIND_DATA_DIR, else /var/lib/tracefind
#   BACKUP_DIR  default: $TRACEFIND_BACKUP_DIR, else /var/backups/tracefind
#
# Copies history.db (required) and stats.db (skipped with a note if it isn't
# there). verify.db is left out on purpose: it only holds hashed sign-in codes
# and send limits that expire by themselves, and the app recreates it.
# The settings file (/etc/tracefind/tracefind.env) is never read or copied.
#
# Uses SQLite's online backup (the sqlite3 CLI's ".backup", or Python's
# sqlite3 backup API when the CLI isn't installed), so it is safe to run while
# the app is up. Each copy is integrity-checked. Only the paths of good copies
# are printed on stdout, one per line; progress and errors go to stderr. Exit
# code is non-zero on any failure, and then every copy made by this run is
# removed. Nothing else is ever deleted.
#
# The copies hold visitors' email addresses, domains and scan results, so the
# folder and files are created readable by the owner only.
set -euo pipefail

DATA="${1:-${TRACEFIND_DATA_DIR:-/var/lib/tracefind}}"
DEST="${2:-${TRACEFIND_BACKUP_DIR:-/var/backups/tracefind}}"
PYTHON="${PYTHON:-python3}"

made=()
die() {
  echo "backup.sh: $*" >&2
  [ "${#made[@]}" -eq 0 ] || rm -f -- "${made[@]}"
  exit 1
}

[ -f "$DATA/history.db" ] || die "database not found (run with sudo?): $DATA/history.db"
[ -r "$DATA/history.db" ] || die "database not readable (run with sudo?): $DATA/history.db"

use_cli=1
if [ "${TRACEFIND_BACKUP_NO_CLI:-}" = "1" ] || ! command -v sqlite3 >/dev/null 2>&1; then
  use_cli=0
  command -v "$PYTHON" >/dev/null 2>&1 || die "neither sqlite3 nor $PYTHON is available"
fi
case "$DEST" in
  *"'"*) die "backup path must not contain a single quote: $DEST" ;;
esac

umask 077
mkdir -p "$DEST" || die "cannot create backup folder: $DEST"
ts="$(date -u +%Y-%m-%d_%H%M%SZ)"

backup_one() {  # NAME -> copies $DATA/NAME.db to $DEST/NAME_<timestamp>.db
  local src="$DATA/$1.db" out="$DEST/$1_${ts}.db" check
  [ -r "$src" ] || die "database not readable (run with sudo?): $src"
  [ ! -e "$out" ] || die "backup already exists, not overwriting: $out"
  made+=("$out")
  if [ "$use_cli" = "1" ]; then
    echo "backup.sh: sqlite3 .backup $src -> $out" >&2
    sqlite3 "$src" ".timeout 10000" ".backup '$out'" || die "sqlite3 .backup failed: $src"
    check="$(sqlite3 "$out" "PRAGMA integrity_check;" 2>&1)" || true
  else
    echo "backup.sh: python sqlite3 backup $src -> $out" >&2
    check="$("$PYTHON" - "$src" "$out" <<'PY'
import sqlite3, sys
src = sqlite3.connect(sys.argv[1], timeout=10)  # existence checked above
dst = sqlite3.connect(sys.argv[2])
with dst:
    src.backup(dst)
print(dst.execute("PRAGMA integrity_check").fetchone()[0])
dst.close()
src.close()
PY
)" || die "python sqlite3 backup failed: $src"
  fi
  [ "$check" = "ok" ] || die "integrity check failed on the copy of $src: $check"
}

backup_one history
if [ -f "$DATA/stats.db" ]; then
  backup_one stats
else
  echo "backup.sh: no stats.db in $DATA, skipped" >&2
fi

printf '%s\n' "${made[@]}"
