#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR=$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
RUNTIME_DIR="${ROOT_DIR}/observability/runtime"
export COMPOSE_PROJECT_NAME=${COMPOSE_PROJECT_NAME:-flare-local-elk}
export OBSERVABILITY_ROOT_DIR="$ROOT_DIR"
export FILEBEAT_CERTS_DIR="${ROOT_DIR}/.secrets/observability/web"
export KIBANA_URL=${KIBANA_URL:-"http://127.0.0.1:${LOCAL_LAB_KIBANA_PORT:-5601}"}
export OBSERVABILITY_COMPOSE_ENV_FILE="${ROOT_DIR}/.env.e2e.example"
export OBSERVABILITY_COMPOSE_FILES=${OBSERVABILITY_COMPOSE_FILES:-"${ROOT_DIR}/docker-compose.yml:${ROOT_DIR}/docker-compose.e2e.yml:${ROOT_DIR}/observability/docker-compose.monitor.yml:${ROOT_DIR}/observability/docker-compose.local.yml"}
compose_args=(--env-file "$OBSERVABILITY_COMPOSE_ENV_FILE" --project-name "$COMPOSE_PROJECT_NAME" --profile observability)
IFS=: read -r -a compose_files <<<"$OBSERVABILITY_COMPOSE_FILES"
for file in "${compose_files[@]}"; do compose_args+=(-f "$file"); done
compose() { docker compose "${compose_args[@]}" "$@"; }

capture_failure() {
  local status=$?
  [ "$status" -eq 0 ] && return
  install -d -m 0750 "$RUNTIME_DIR"
  compose ps --all >"${RUNTIME_DIR}/local-lab-ps.txt" 2>&1 || true
  compose logs --no-color --timestamps >"${RUNTIME_DIR}/local-lab-logs.txt" 2>&1 || true
  printf 'Local lab failed; containers, queues and volumes were preserved. Diagnostics: %s\n' "$RUNTIME_DIR" >&2
  exit "$status"
}
trap capture_failure ERR

bootstrap() {
  "${ROOT_DIR}/observability/scripts/bootstrap-secrets.sh"
  "${ROOT_DIR}/observability/scripts/bootstrap-prevention.sh"
}
validate() { "${ROOT_DIR}/observability/scripts/validate-config.sh"; }

up() {
  bootstrap
  compose up -d elasticsearch
  compose up --wait --wait-timeout 240 -d elasticsearch
  "${ROOT_DIR}/observability/scripts/setup-elastic.sh"
  compose up -d logstash kibana
  compose up --wait --wait-timeout 300 -d logstash kibana
  "${ROOT_DIR}/observability/scripts/backup-kibana-before-import.sh"
  "${ROOT_DIR}/observability/scripts/setup-kibana.sh"
  compose build app
  compose build nginx
  compose build gateway
  compose up --wait --wait-timeout 300 -d db redis mailpit app nginx filebeat
  # Filebeat inputs and Logstash pipeline bind mounts are not tracked by Compose
  # hashes; recreate them after config changes while preserving their volumes.
  compose up --wait --wait-timeout 180 --force-recreate --no-deps -d logstash filebeat
  compose up --wait --wait-timeout 180 -d gateway
  printf 'Flare local ELK is ready: Web http://127.0.0.1:%s, Kibana http://127.0.0.1:%s.\n' "${LOCAL_LAB_WEB_PORT:-8088}" "${LOCAL_LAB_KIBANA_PORT:-5601}"
}

verify() { "${ROOT_DIR}/observability/scripts/verify-local-lab.sh"; }
evidence() { "${ROOT_DIR}/observability/scripts/create-evidence.sh"; }
down() { compose down --remove-orphans; }

archive_v43() {
  "${ROOT_DIR}/observability/scripts/backup-local-db.sh"
  compose stop app

  # Older local overlays may have left AI writers that are absent from the
  # current Compose files. Stop only containers owned by this exact project.
  for service in ueba-worker postlogin-worker; do
    worker_ids=$(docker ps -q --filter "label=com.docker.compose.project=${COMPOSE_PROJECT_NAME}" \
      --filter "label=com.docker.compose.service=${service}")
    for worker_id in $worker_ids; do docker stop --time 30 "$worker_id" >/dev/null; done
  done

  archive_result=$(python3 "${ROOT_DIR}/observability/scripts/archive-ai-data.py" --environment local)
  printf '%s' "$archive_result" | jq -e '.status=="AI_ARCHIVE_READY" and .private==true and (.archive_sha256|test("^[0-9a-f]{64}$"))' >/dev/null

  # Remove only archived worker containers and the exact model volume. Keep all
  # other local lab containers and data volumes intact.
  for service in ueba-worker postlogin-worker ueba-model-data-init; do
    worker_ids=$(docker ps -aq --filter "label=com.docker.compose.project=${COMPOSE_PROJECT_NAME}" \
      --filter "label=com.docker.compose.service=${service}")
    for worker_id in $worker_ids; do
      labels=$(docker inspect --format '{{ index .Config.Labels "com.docker.compose.project" }}|{{ index .Config.Labels "com.docker.compose.service" }}' "$worker_id")
      [ "$labels" = "${COMPOSE_PROJECT_NAME}|${service}" ] || {
        printf 'Refusing an unowned retired worker container.\n' >&2; return 1;
      }
      docker rm "$worker_id" >/dev/null
    done
  done

  model_volume=${COMPOSE_PROJECT_NAME}_ueba-model-data
  if docker volume inspect "$model_volume" >/dev/null 2>&1; then
    volume_labels=$(docker volume inspect --format '{{ index .Labels "com.docker.compose.project" }}|{{ index .Labels "com.docker.compose.volume" }}' "$model_volume")
    [ "$volume_labels" = "${COMPOSE_PROJECT_NAME}|ueba-model-data" ] || {
      printf 'Refusing an unowned AI model volume.\n' >&2; return 1;
    }
    volume_holders=$(docker ps -aq --filter "volume=${model_volume}")
    [ -z "$volume_holders" ] || {
      printf 'AI model volume still has container references.\n' >&2; return 1;
    }
    docker volume rm "$model_volume" >/dev/null
  fi

  token_file=${ROOT_DIR}/.secrets/ueba/worker.token
  if [ -e "$token_file" ] || [ -L "$token_file" ]; then
    [ ! -L "$token_file" ] || { printf 'AI worker token path is a symlink.\n' >&2; return 1; }
    rm -f -- "$token_file"
    rmdir "${ROOT_DIR}/.secrets/ueba" 2>/dev/null || true
  fi
  for old_ai_data in "${RUNTIME_DIR}"/*; do
    [ -e "$old_ai_data" ] || continue
    data_name=$(basename "$old_ai_data")
    case "$data_name" in
      ueba-*|postlogin-*|auth-pilot-*)
        [ ! -L "$old_ai_data" ] || { printf 'AI runtime path is a symlink: %s\n' "$data_name" >&2; return 1; }
        rm -rf -- "$old_ai_data"
        ;;
    esac
  done

  old_network=${COMPOSE_PROJECT_NAME}_ueba-internal
  if docker network inspect "$old_network" >/dev/null 2>&1; then
    network_labels=$(docker network inspect --format '{{ index .Labels "com.docker.compose.project" }}|{{ index .Labels "com.docker.compose.network" }}' "$old_network")
    [ "$network_labels" = "${COMPOSE_PROJECT_NAME}|ueba-internal" ] || {
      printf 'Refusing an unowned retired AI network.\n' >&2; return 1;
    }
    network_containers=$(docker network inspect --format '{{ len .Containers }}' "$old_network")
    [ "$network_containers" = 0 ] || { printf 'Retired AI network still has attached containers.\n' >&2; return 1; }
    docker network rm "$old_network" >/dev/null
  fi

  printf '%s\n' "$archive_result"
  printf 'Schema-42 backup and AI archive are private under %s. App remains stopped; run local-lab.sh up to apply V43.\n' \
    "${ROOT_DIR}/observability/runtime/private-backups"
}

purge() {
  [ "${LOCAL_LAB_PURGE_CONFIRM:-}" = yes ] || { printf 'Set LOCAL_LAB_PURGE_CONFIRM=yes to delete local volumes and observability secrets.\n' >&2; exit 1; }
  compose down --volumes --remove-orphans
  rm -rf "${ROOT_DIR}/.secrets/observability" "$RUNTIME_DIR"
  printf 'Local ELK volumes, runtime files and observability secrets were purged.\n'
}

all() {
  bootstrap
  validate
  up
  verify
  evidence
}

case "${1:-}" in
  bootstrap) bootstrap ;;
  validate) validate ;;
  up) up ;;
  verify) verify ;;
  evidence) evidence ;;
  down) down ;;
  archive-v43) archive_v43 ;;
  purge) purge ;;
  all) all ;;
  *) printf 'Usage: %s {bootstrap|validate|up|verify|evidence|down|archive-v43|purge|all}\n' "$0" >&2; exit 2 ;;
esac
