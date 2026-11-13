#!/usr/bin/env bash
set -Eeuo pipefail
ROOT_DIR=$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
[ "$ROOT_DIR" = /opt/flare ] || { printf 'AWS database backup requires /opt/flare.\n' >&2; exit 2; }
[ -f "$ROOT_DIR/.env" ] && grep -qx 'FLARE_ENVIRONMENT=aws-lab' "$ROOT_DIR/.env" || {
  printf 'AWS lab marker is missing.\n' >&2; exit 2;
}
backup_dir="$ROOT_DIR/observability/runtime/private-backups/aws"
umask 077
install -d -m 0700 "$backup_dir"
[ ! -L "$backup_dir" ] && [ "$(stat -c '%a:%u' "$backup_dir")" = "700:$(id -u)" ] || {
  printf 'Private AWS backup directory permissions are invalid.\n' >&2; exit 1;
}
stamp=$(date -u +%Y%m%dT%H%M%SZ)
name="mysql-aws-${stamp}-$(od -An -N6 -tx1 /dev/urandom | tr -d ' \n').sql.gz"
partial="$backup_dir/${name}.partial"
final="$backup_dir/$name"
cleanup() { [ ! -e "$partial" ] || rm -f -- "$partial"; }
trap cleanup EXIT
/opt/flare/observability/scripts/aws-compose.sh web exec -T db sh -ceu '
  MYSQL_PWD="$MYSQL_ROOT_PASSWORD" exec mysqldump --single-transaction --quick \
    --no-tablespaces --routines --triggers --events --hex-blob -u root "$MYSQL_DATABASE"
' | gzip -c > "$partial"
gzip -t "$partial"
[ -s "$partial" ] && [ "$(stat -c '%h' "$partial")" = 1 ] || {
  printf 'Database snapshot is empty or linked unexpectedly.\n' >&2; exit 1;
}
chmod 0600 "$partial"
mv -- "$partial" "$final"
sha=$(sha256sum "$final" | cut -d ' ' -f1)
trap - EXIT
printf '{"status":"FULL_AWS_DB_BACKUP_READY","file":"%s","sha256":"%s","private":true}\n' "$name" "$sha"
