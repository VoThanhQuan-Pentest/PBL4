#!/usr/bin/env bash
# Run on the approved lab Web host with application writers already quiesced.
set -Eeuo pipefail
umask 077
wrapper=/srv/flare/deploy/flare-compose
output=${1:?Usage: backup-soc-live.sh /absolute/private/new-directory}
[[ $# == 1 && "$output" == /* && -x "$wrapper" && ! -L "$wrapper" ]]
[[ "$(realpath -e -- "$(dirname -- "$output")")" == "$(dirname -- "$output")" ]]
running_writers=$("$wrapper" ps --status running -q app nginx gateway </dev/null)
[[ -z "$running_writers" ]] || { printf '%s\n' 'Application writers must be quiesced before the checkpoint.' >&2; exit 2; }
mkdir -m 0700 -- "$output"
cd -- "$output"
trap '[[ ! -e mysql.sql.gz.partial ]] || rm -- mysql.sql.gz.partial; [[ ! -e redis.rdb.partial ]] || rm -- redis.rdb.partial' EXIT

"$wrapper" exec -T db sh -ceu '
    MYSQL_PWD="$MYSQL_ROOT_PASSWORD" exec mysql -N -B -u root "$MYSQL_DATABASE" -e "
        SELECT version,checksum FROM flyway_schema_history WHERE success=1 ORDER BY installed_rank
    "
' </dev/null > flyway.tsv
test -s flyway.tsv
"$wrapper" exec -T db sh -ceu '
    MYSQL_PWD="$MYSQL_ROOT_PASSWORD" exec mysqldump --single-transaction --quick         --no-tablespaces --routines --triggers --events --hex-blob -u root "$MYSQL_DATABASE"
' </dev/null | gzip -c > mysql.sql.gz.partial
gzip -t mysql.sql.gz.partial
test -s mysql.sql.gz.partial
mv -- mysql.sql.gz.partial mysql.sql.gz

"$wrapper" exec -T redis sh -ceu '
    export REDISCLI_AUTH="$REDIS_PASSWORD"
    redis-cli --rdb -
' </dev/null > redis.rdb.partial
[[ "$(head -c 5 -- redis.rdb.partial)" == REDIS ]]
"$wrapper" exec -T redis redis-check-rdb /dev/stdin < redis.rdb.partial >/dev/null
mv -- redis.rdb.partial redis.rdb
sha256sum flyway.tsv mysql.sql.gz redis.rdb > SHA256SUMS
sha256sum -c SHA256SUMS
