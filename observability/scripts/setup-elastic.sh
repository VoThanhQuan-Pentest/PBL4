#!/usr/bin/env bash
set -Eeuo pipefail

# Bootstrap Elasticsearch through its private Compose network. Port 9200 stays
# unpublished; credentials are read from mounted files and request stdin.
ROOT_DIR=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
SECRETS_DIR=${OBSERVABILITY_SECRETS_DIR:-"${ROOT_DIR}/.secrets/observability"}
MONITOR_DIR="${SECRETS_DIR}/monitor"
SPACE_ID=${KIBANA_SPACE_ID:-flare-lab}
[[ "$SPACE_ID" =~ ^[a-z0-9_-]{1,64}$ ]] || { printf "%s\n" "Invalid Kibana space ID" >&2; exit 2; }

for binary in docker jq; do
  command -v "$binary" >/dev/null 2>&1 || { printf 'Missing required command: %s\n' "$binary" >&2; exit 1; }
done
for path in elasticsearch.password kibana-system.password logstash-internal.password analyst.password siem-reader.password; do
  [ -r "${MONITOR_DIR}/${path}" ] || { printf 'Run observability/scripts/bootstrap-secrets.sh first.\n' >&2; exit 1; }
done

compose_args=()
if [ -n "${OBSERVABILITY_COMPOSE_FILES:-}" ]; then
  IFS=: read -r -a compose_files <<<"$OBSERVABILITY_COMPOSE_FILES"
  for file in "${compose_files[@]}"; do compose_args+=(-f "$file"); done
else
  compose_args=(-f "${ROOT_DIR}/observability/docker-compose.monitor.yml")
fi
if [ -n "${OBSERVABILITY_COMPOSE_ENV_FILE:-}" ]; then
  compose_args=(--env-file "$OBSERVABILITY_COMPOSE_ENV_FILE" "${compose_args[@]}")
fi
compose() { docker compose "${compose_args[@]}" "$@"; }

elastic_api() {
  local method=$1 endpoint=$2
  compose exec -T elasticsearch bash -ceu '
    method=$1
    endpoint=$2
    password=$(cat /run/flare-secrets/elasticsearch.password)
    args=(--fail --silent --show-error --cacert /usr/share/elasticsearch/config/certs/ca.crt --user "elastic:${password}" -X "$method")
    if [[ "$method" != GET && "$method" != HEAD ]]; then
      args+=(-H "Content-Type: application/json" --data-binary @-)
    fi
    curl "${args[@]}" "https://localhost:9200${endpoint}"
  ' -- "$method" "$endpoint"
}

wait_for_elasticsearch() {
  for attempt in $(seq 1 60); do
    if elastic_api GET '/_cluster/health?wait_for_status=yellow&timeout=1s' </dev/null >/dev/null 2>&1; then
      return 0
    fi
    sleep 2
  done
  printf 'Elasticsearch did not become ready inside Compose.\n' >&2
  return 1
}

put_file() {
  elastic_api PUT "$1" <"$2" >/dev/null
}

ensure_data_stream() {
  local name=$1
  elastic_api GET "/_data_stream/${name}" </dev/null >/dev/null 2>&1 || \
    elastic_api PUT "/_data_stream/${name}" </dev/null >/dev/null
}

wait_for_elasticsearch
put_file '/_index_template/flare-nginx-access' "${ROOT_DIR}/observability/elasticsearch/templates/nginx-access.json"
put_file '/_index_template/flare-nginx-parse-error' "${ROOT_DIR}/observability/elasticsearch/templates/nginx-parse-error.json"
put_file '/_index_template/flare-security-events' "${ROOT_DIR}/observability/elasticsearch/templates/flare-security.json"
# dynamic:false indices need the additive fields on existing backing indices too.
# Run before enabling the new producer. Failure stops setup; do not repair mappings by deleting data.
if elastic_api GET '/_data_stream/logs-flare.security-lab' </dev/null >/dev/null 2>&1; then
  jq '.template.mappings' "${ROOT_DIR}/observability/elasticsearch/templates/flare-security.json" | \
    elastic_api PUT '/logs-flare.security-lab/_mapping' >/dev/null
fi
put_file '/_index_template/flare-security-errors' "${ROOT_DIR}/observability/elasticsearch/templates/flare-security-error.json"
put_file '/_index_template/flare-prevention-events' "${ROOT_DIR}/observability/elasticsearch/templates/flare-prevention.json"
if elastic_api GET '/_data_stream/logs-flare.prevention-lab' </dev/null >/dev/null 2>&1; then
  jq '.template.mappings' "${ROOT_DIR}/observability/elasticsearch/templates/flare-prevention.json" | elastic_api PUT '/logs-flare.prevention-lab/_mapping' >/dev/null
fi
put_file '/_index_template/flare-prevention-errors' "${ROOT_DIR}/observability/elasticsearch/templates/flare-prevention-error.json"

jq -nc '{cluster:["monitor"],indices:[{names:["logs-nginx.access-lab","logs-nginx.parse_error-lab","logs-flare.security-lab","logs-flare.security_error-lab","logs-flare.prevention-lab","logs-flare.prevention_error-lab"],privileges:["auto_configure","create_doc"]}],applications:[],run_as:[],metadata:{description:"Logstash health monitoring plus write-only access to Flare lab streams"}}' |
  elastic_api PUT '/_security/role/flare_ingest' >/dev/null
jq -nc --arg space "$SPACE_ID" '{cluster:[],indices:[{names:["logs-nginx.access-lab","logs-nginx.parse_error-lab","logs-flare.security-lab","logs-flare.security_error-lab","logs-flare.prevention-lab","logs-flare.prevention_error-lab",(".alerts-security.alerts-" + $space),(".internal.alerts-security.alerts-" + $space + "-*")],privileges:["read","view_index_metadata"]}],applications:[{application:"kibana-.kibana",privileges:["feature_discover.read","feature_dashboard.read","feature_maps.read","feature_securitySolution.read"],resources:[("space:" + $space)]}],run_as:[],metadata:{description:"Read-only Flare Lab analyst for Discover, dashboards, maps and security alerts"}}' |
  elastic_api PUT '/_security/role/flare_analyst' >/dev/null
jq -nc --arg space "$SPACE_ID" '{cluster:[],indices:[{names:["logs-nginx.access-lab","logs-flare.security-lab","logs-flare.prevention-lab",(".alerts-security.alerts-" + $space),(".internal.alerts-security.alerts-" + $space + "-*")],privileges:["read","view_index_metadata"]}],applications:[],run_as:[],metadata:{description:"Read-only backend service account for Flare SIEM APIs"}}' |
  elastic_api PUT '/_security/role/flare_siem_reader' >/dev/null

jq -Rrs 'rtrimstr("\n") | {password:.,roles:["flare_ingest"],full_name:"Flare Logstash ingest"}' <"${MONITOR_DIR}/logstash-internal.password" |
  elastic_api PUT '/_security/user/logstash_internal' >/dev/null
jq -Rrs 'rtrimstr("\n") | {password:.,roles:["flare_analyst"],full_name:"Flare Lab analyst"}' <"${MONITOR_DIR}/analyst.password" |
  elastic_api PUT '/_security/user/flare_analyst' >/dev/null
jq -Rrs 'rtrimstr("\n") | {password:.,roles:["flare_siem_reader"],full_name:"Flare SIEM backend reader"}' <"${MONITOR_DIR}/siem-reader.password" |
  elastic_api PUT '/_security/user/flare_siem_reader' >/dev/null
jq -Rrs 'rtrimstr("\n") | {password:.}' <"${MONITOR_DIR}/kibana-system.password" |
  elastic_api POST '/_security/user/kibana_system/_password' >/dev/null

ensure_data_stream logs-nginx.access-lab
ensure_data_stream logs-nginx.parse_error-lab
ensure_data_stream logs-flare.security-lab
ensure_data_stream logs-flare.security_error-lab
ensure_data_stream logs-flare.prevention-lab
ensure_data_stream logs-flare.prevention_error-lab
# A data-stream template only affects future backing indices. Rollover once
# when the new count field is absent so dynamic:false does not discard it.
prevention_mapping=$(elastic_api GET '/logs-flare.prevention-lab/_mapping' </dev/null)
if ! printf '%s' "$prevention_mapping" | jq -e '
  to_entries[0].value.mappings.properties.flare.properties.prevention.properties.count.type=="integer"
' >/dev/null 2>&1; then
  printf '%s' '{}' | elastic_api POST '/logs-flare.prevention-lab/_rollover' >/dev/null
fi
printf '%s' '{"data_retention":"7d"}' | elastic_api PUT '/_data_stream/logs-nginx.access-lab/_lifecycle' >/dev/null
printf '%s' '{"data_retention":"3d"}' | elastic_api PUT '/_data_stream/logs-nginx.parse_error-lab/_lifecycle' >/dev/null
printf '%s' '{"data_retention":"30d"}' | elastic_api PUT '/_data_stream/logs-flare.security-lab/_lifecycle' >/dev/null
printf '%s' '{"data_retention":"3d"}' | elastic_api PUT '/_data_stream/logs-flare.security_error-lab/_lifecycle' >/dev/null
printf '%s' '{"data_retention":"30d"}' | elastic_api PUT '/_data_stream/logs-flare.prevention-lab/_lifecycle' >/dev/null
printf '%s' '{"data_retention":"3d"}' | elastic_api PUT '/_data_stream/logs-flare.prevention_error-lab/_lifecycle' >/dev/null

printf 'Elasticsearch templates, retention and least-privilege users are ready.\n'
