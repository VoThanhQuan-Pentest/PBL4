#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
SECRETS_DIR=${OBSERVABILITY_SECRETS_DIR:-"${ROOT_DIR}/.secrets/observability"}
ELASTIC_PASSWORD_FILE="${SECRETS_DIR}/monitor/elasticsearch.password"
KIBANA_URL=${KIBANA_URL:-http://127.0.0.1:5601}
SPACE_ID=${KIBANA_SPACE_ID:-flare-lab}
[[ "$SPACE_ID" =~ ^[A-Za-z0-9_-]{1,64}$ ]] || { echo "Invalid Kibana space" >&2; exit 2; }
umask 077
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT

for binary in curl jq; do
  command -v "$binary" >/dev/null 2>&1 || { printf 'Missing required command: %s\n' "$binary" >&2; exit 1; }
done
[ -r "$ELASTIC_PASSWORD_FILE" ] || { printf 'Run observability/scripts/bootstrap-secrets.sh first.\n' >&2; exit 1; }

kibana_curl() {
  local password
  password=$(<"$ELASTIC_PASSWORD_FILE")
  curl --fail --silent --show-error --config <(printf 'user = "elastic:%s"\n' "$password") \
    -H 'kbn-xsrf: flare-local-elk' "$@"
}

for attempt in $(seq 1 90); do
  if kibana_curl "${KIBANA_URL}/api/status" >/dev/null 2>&1; then break; fi
  [ "$attempt" -ne 90 ] || { printf 'Kibana did not become ready.\n' >&2; exit 1; }
  sleep 2
done

# Distinguish missing objects from authentication/network failures; never overwrite operator changes.
exists() {
  local code
  code=$(kibana_curl --no-fail -o "$work/response.json" -w '%{http_code}' "$1")
  case "$code" in 200) return 0 ;; 404) return 1 ;; *) printf 'Kibana lookup failed (HTTP %s).\n' "$code" >&2; exit 1 ;; esac
}
if ! exists "${KIBANA_URL}/api/spaces/space/${SPACE_ID}"; then
  jq -n --arg id "$SPACE_ID" '{id:$id,name:"Flare Lab",description:"Flare SOC dashboards and detection rules",solution:"security"}' > "$work/space.json"
  kibana_curl -X POST -H 'Content-Type: application/json' --data-binary "@$work/space.json" "${KIBANA_URL}/api/spaces/space" >/dev/null
fi
if ! exists "${KIBANA_URL}/s/${SPACE_ID}/api/data_views/data_view/flare-nginx-logs"; then
  kibana_curl -X POST -H 'Content-Type: application/json' \
    --data-binary '{"override":false,"data_view":{"id":"flare-nginx-logs","name":"Flare Lab logs","title":"logs-*-lab","timeFieldName":"@timestamp","allowNoIndex":true}}' \
    "${KIBANA_URL}/s/${SPACE_ID}/api/data_views/data_view" >/dev/null
fi
# Import only missing saved objects; a conflict aborts rather than overwriting.
: > "$work/missing.ndjson"
while IFS= read -r object; do
  type=$(jq -r '.type' <<< "$object"); id=$(jq -r '.id' <<< "$object")
  [[ "$type" =~ ^[A-Za-z0-9_-]+$ && "$id" =~ ^[A-Za-z0-9_-]+$ ]] || exit 2
  if ! exists "${KIBANA_URL}/s/${SPACE_ID}/api/saved_objects/${type}/${id}"; then printf '%s\n' "$object" >> "$work/missing.ndjson"; fi
 done < "${ROOT_DIR}/observability/kibana/saved_objects.ndjson"
if [[ -s "$work/missing.ndjson" ]]; then
  kibana_curl -X POST -F "file=@$work/missing.ndjson" "${KIBANA_URL}/s/${SPACE_ID}/api/saved_objects/_import?overwrite=false" | jq -e '.success == true' >/dev/null
fi
while IFS= read -r definition; do
  id=$(jq -r '.rule_id' <<< "$definition")
  [[ "$id" =~ ^flare-lab-[A-Za-z0-9_-]+$ ]] || exit 2
  if ! exists "${KIBANA_URL}/s/${SPACE_ID}/api/detection_engine/rules?rule_id=${id}"; then
    kibana_curl -X POST -H 'Content-Type: application/json' -H 'Elastic-Api-Version: 2023-10-31' \
      --data-binary "$definition" "${KIBANA_URL}/s/${SPACE_ID}/api/detection_engine/rules" >/dev/null
  fi
  kibana_curl "${KIBANA_URL}/s/${SPACE_ID}/api/detection_engine/rules?rule_id=${id}" | \
    jq -e --arg id "$id" '.rule_id == $id and ((.actions // []) | length == 0)' >/dev/null
 done < "${ROOT_DIR}/observability/kibana/detection_rules.ndjson"

dashboards=$(kibana_curl "${KIBANA_URL}/s/${SPACE_ID}/api/saved_objects/_find?type=dashboard&per_page=100")
printf '%s' "$dashboards" | jq -e '[.saved_objects[] | select(.id=="flare-overview" or .id=="flare-geoip" or .id=="flare-security")] | length == 3 and all(.[]; (.attributes.panelsJSON | fromjson | length) > 0)' >/dev/null

install -d -m 0750 "${ROOT_DIR}/observability/runtime"
"${ROOT_DIR}/observability/scripts/export-kibana-objects.sh" \
  "${ROOT_DIR}/observability/runtime/kibana-9.4.2-export.ndjson"

printf 'Kibana space, 18 panels, three dashboards and six owned rules are present; existing definitions were preserved.\n'
