# Flare AWS–ELK lab runbook

This directory owns the Elastic Stack 9.4.2 lab for Nginx access data. The local path is fully executable; the Terraform/AWS path is **statically validated, not deployed in repository evidence**. None of these scripts run `terraform apply`, create AWS resources, or destroy AWS state. `verify-aws-lab.sh` is a read-only acceptance gate for a deployment created explicitly by its owner.

## Local lifecycle

Requirements: Docker Compose 2.35+, `bash`, `curl`, `jq`, `openssl`, x86_64, about 16 GB RAM and Internet access for pinned images/GeoIP data.

```bash
observability/scripts/local-lab.sh bootstrap  # PKI, password files, keystores
observability/scripts/local-lab.sh validate   # shell/JSON/Compose/Filebeat/Logstash
observability/scripts/local-lab.sh up         # ordered startup and idempotent imports
observability/scripts/local-lab.sh verify     # pipeline, queues, roles and six rules
observability/scripts/local-lab.sh evidence   # report plus 1440×900 screenshots
observability/scripts/local-lab.sh down       # preserve data, queues and secrets
```

`local-lab.sh all` runs the first five steps. Failure preserves containers, named volumes and queues; diagnostics are written to `observability/runtime/`. Purge is deliberately gated:

```bash
LOCAL_LAB_PURGE_CONFIRM=yes observability/scripts/local-lab.sh purge
```

Local published endpoints default to `127.0.0.1:8088` (Prevention Gateway/Web), `127.0.0.1:8089` (SOC recovery API) and `127.0.0.1:5601` (Kibana); use `LOCAL_LAB_WEB_PORT`, `LOCAL_LAB_RECOVERY_PORT` and `LOCAL_LAB_KIBANA_PORT` instead of stopping an existing user service when a port is occupied. The recovery listener is loopback-only and forwards only authentication/SIEM APIs; Spring Boot still enforces SOC roles. MySQL E2E and Mailpit are also loopback-only. Elasticsearch `9200/9300` and Logstash `5044` are not published. Filebeat and Logstash share the internal `observability-beats` network; mTLS verifies the `logstash` SAN.

### Local WAF, attack signatures and IP intelligence

The public Web port is served by a Go gateway using Coraza and OWASP CRS, then
the existing Nginx and Spring Boot application. The gateway enforces only
approved signatures in `PUBLISHING` or `ACTIVE`; OWASP CRS runs in detection-only mode so its
generic rules do not unexpectedly block commerce. The public request body is
bounded to 1 MiB and inspected in memory. The prevention log stores only an
event ID, trace ID, source IP, matched rule ID, policy version and action. It
does not store request bodies, cookies, tokens or raw query values.

Open **Attack signatures** in JavaFX to propose a pattern, run matching and
benign fixtures through the same Coraza build used by the gateway, then have
SOC/Admin activate it. A passing test does not activate a rule. The API
and JavaFX both support custom positive/benign fixtures; expand **Custom signature
test fixtures** for a SQLi/XSS/traversal rule scoped to a method or path. Use
synthetic examples only. The default test button covers unscoped rules.
The API
marks an approved rule `PUBLISHING`, and the gateway enforces it as part of the
approved policy. The UI marks it `ACTIVE` only after the gateway acknowledges
its checksum. The built-in
demo pattern `GET /.env` is safe to exercise only on the local lab:

```bash
curl -i http://127.0.0.1:8088/.env
```

After activation this returns HTTP 403 before Nginx/application. A normal API
health request remains HTTP 200. The loopback recovery origin can still reach
the authenticated SOC API when a public client IP is blocked.

Gateway rate limits start at 100 requests/second with a burst of 200 for all
HTTP and 30/second with a burst of 60 for API requests. Three active-signature
matches from one IP in 60 seconds create a 15-minute IP block. Endpoint
enumeration requires at least 20 distinct paths and 10 error responses in each
of two completed minute windows, then blocks for 10 minutes. Five failed
logins in five minutes trigger IP lookups but do not alone block the whole IP.
These are lab defaults and should be tuned from measured traffic.

SOC detection rules run every minute and alert at these thresholds for all traffic:

| Signal | Threshold | Group |
| --- | --- | --- |
| Request rate | 30 requests / 2 minutes | Service + source IP |
| HTTP 403/404 | 5 responses / 2 minutes | Service + source IP |
| Failed login (401/429) | 3 requests / 5 minutes | Service + source IP |
| HTTP 5xx | 2 responses / 3 minutes | Service |
| URL heuristic / scanner User-Agent | 1 event / 2 minutes | Matching event |

The request-rate rule excludes health endpoints and successful `/assets/` requests.
These rules have no automatic response actions. Gateway enforcement above is configured separately.
For an owned deployment, five slow requests to distinct nonexistent `/soc-check-<unique-id>/<number>.png`
paths exercise the 403/404 rule; allow two rule/sync cycles before inspecting the queue.
Use a separate test source when exercising manual IP blocking so management access remains available.

Queue and Dashboard order incidents by latest source/detection time, then incident identity,
before pagination. Queue and Dashboard show only the first retained log time (or the first
incident detection when logs are unavailable), English severity, and the website domain.
Detailed timestamps and provenance remain in incident details; anonymous account cells show
`Chưa ghi nhận đăng nhập` when no authenticated event is retained. The opt-in
`includeAccountContext=true` projection lists server-authenticated accounts sharing the case's
IP and bounded time window; the account column shows their usernames. Multiple accounts remain separate and this
context never supplies a containment/revocation target. Incident details have no log timeline tab. The analyst confirms either True
or False-positive; confirmation saves the investigation note and conclusion atomically.
Account response buttons require an assigned case and a verified customer target; backend
permission and evidence checks apply. After claiming an IP incident, `Chọn tài khoản cho ca này`
opens authenticated `flare.security` events prefiltered to that case's IP/time. Select one log
to link the response account to the existing incident; session revocation and isolation use
that same case. The backend checks the ELK event against its stored authenticated event,
customer role, IP/time window, assignee and incident version, and records the selected reference.
True confirmation checks actual pending gateway/account
actions automatically. Configured addresses are not observed request evidence. GeoIP coordinates use four decimal places; unknown values remain `—`.

Provider lookups run in a background worker, never in the request path. Cache
durations are 24 hours for IPinfo and 6 hours for AbuseIPDB; timeouts are two
seconds, concurrency is one job and the local budget is 100 attempts/provider/day.
Only a numeric public IPv4/IPv6 address is sent. IPinfo Lite supplies country
and ASN; it does not supply VPN/proxy or abuse confidence fields, so those fields
stay unavailable. AbuseIPDB confidence and report counts are shown as provider
evidence, not as a probability that this request is malicious. Missing keys,
timeouts and stale results are labelled explicitly. Rows without a successful
provider response carry `UNAVAILABLE` provenance; `REAL` requires a fresh
provider response, and local fixtures carry `DEMO_ONLY`.

`observability/scripts/local-lab.sh bootstrap` creates
`.secrets/prevention/gateway.token`, `ipinfo.token` and `abuseipdb.key`
outside Git. The two provider files may remain empty. To use real lookups,
obtain your own API keys and enter them locally in those files; do not send keys
in chat. Each file must contain only its raw token/key, not an API URL,
`token=...`, `Bearer ...` or a shell assignment. The app reports
`INVALID_CONFIG` for these pasted formats without calling the provider.
**IP intelligence** includes an Admin-only TEST-NET sample button
whose records carry `DEMO_ONLY`; it does not call either provider. The normal
lookup button only queues a request and displays each provider's status/time.

The WAF uses Redis for the short-window signature counter and rapid temporary
ban key; an allowlisted gateway event is also durably sent through Filebeat and
Logstash. Spring projects it into a `PREVENTION` incident and MySQL block
history. The loopback-only management listener on 8089 permits only auth/SIEM
routes, and Spring still enforces authorization. If Redis is unavailable, the
gateway keeps its loaded signature policy and local rate limiter, reports
`DEGRADED_REDIS`; Redis signature counters cannot create rapid bans, though
persisted events can still be assessed by the backend after reaching ELK.

### Local single-queue SOC lab

The SOC client uses one `SOC` role and a single incident queue. Alert evidence comes
from ELK and deterministic server-auth correlation. OTP and explicit response controls
remain separate from detection rules. JavaFX Settings contains SIEM health and declared
test windows; it has no model training, watchlist, or post-login decision screens.

Use the existing private database backup before upgrading an already-used local lab.
On schema 42, `V43` removes AI tables and AI incidents. If the database contains AI
records, export them with the private archive workflow and ensure any pending control
or gateway changes are resolved before applying the migration. The AWS deploy script
runs these gates before replacing the application. For a clean database with only the
default disabled legacy policy row, the migration can proceed without an AI archive.

Targeted Docker regressions can be run without the full ELK lab:

```bash
scripts/verify-docker-runtime-regressions.sh
scripts/verify-redis-volume-migration.sh
```

Both scripts generate a unique Compose project by default and remove only the
resources created for that project.

The low-volume traffic entrypoints have an executable contract test:

```bash
observability/scripts/test-owned-traffic-contracts.sh
```

It verifies the CSRF-aware `username` login payload, query-form traversal
signal, and automatic app recovery in the AWS 5xx scenario without contacting
a real target.

## In-place schema-42 to schema-43 update

The release removes the model worker and its SOC screens, merges legacy SOC account
roles to `SOC`, and keeps Admin separate. It updates the existing Web EC2 service;
it does not create infrastructure or run Terraform. Existing account IDs, usernames
and password hashes are preserved, and `auth_version` is advanced to force a new login.

`observability/scripts/deploy-web.sh` first takes a complete MySQL snapshot and
imports it into a disposable network-isolated MySQL container. It then stops only the
Web app and retired worker, exports the model volume and AI-linked database records
under `observability/runtime/private-backups/ai-archives/`, writes a SHA-256 receipt
in MySQL, and only then starts the V43 application migration. The receipt also binds
checksums for any exported worker volume or runtime AI files. Both private archives
remain on the Web host and must not be attached to issue reports.

V43 refuses to proceed if the archive is stale or its AI-row counts differ, or if an
incident-linked containment action is pending/failed, a gateway signature transition
is in flight, an active signature lacks approval/test proof, or an active IP block
has not received gateway ACK. Operator-approved controls are moved to generic MANUAL
SOC-control cases with an audit record. Pending OTP and raw server-authentication
evidence are preserved. A brand-new database with only the default disabled legacy
policy row can migrate without an AI archive because it contains no AI records.

Before a standalone local upgrade from an existing schema-42 database, use the gated
local archive command:

```bash
observability/scripts/local-lab.sh archive-v43
observability/scripts/local-lab.sh up
observability/scripts/local-lab.sh verify
```

`archive-v43` saves a full private SQL backup, stops the app and any old AI worker,
exports the database/model/runtime archive and records its receipt, then removes only
the archived worker containers, model volume, token and AI-named runtime files. MySQL
and Elastic remain up for export. It leaves the app stopped so `up` can build the new
release and apply V43. If any archive gate fails, the app remains stopped and Flyway
has not run. On AWS, use the gated deployment script; it performs backup, restore
check, archive and rollout in that order. Do not use `down -v`, prune Docker
resources, or restore an old app image against schema 43. Recovery uses the full
schema-42 SQL backup and the matching application release as a coordinated restore.

## AWS acceptance lifecycle

The lab Terraform intentionally keeps subnet-wide automatic public addressing
off, while the two explicit EC2 resources opt into launch-time public IPv4.
This gives cloud-init Internet access before their stable EIPs are associated;
the lab has no NAT Gateway. `terraform test` locks this contract.

After an explicit, reviewed `terraform apply`, deploy Monitor before Web. Run
owned traffic from the named tester CIDR, then generate real AWS 5xx responses
with the recovery-gated script:

```bash
I_OWN_THIS_TARGET=yes WEB_HOST=ubuntu@<web-eip> \
  FLARE_LAB_TARGET=http://<web-eip> FLARE_LAB_ALLOWED_HOST=<web-eip> \
  observability/scripts/traffic-5xx-owned-aws.sh
```

When all six rule scenarios have run, collect sanitized runtime evidence:

```bash
I_OWN_THIS_TARGET=yes \
  WEB_HOST=ubuntu@<web-eip> MONITOR_HOST=ubuntu@<monitor-eip> \
  FLARE_LAB_TARGET=http://<web-eip> FLARE_LAB_ALLOWED_HOST=<web-eip> \
  observability/scripts/verify-aws-lab.sh
```

The acceptance gate requires cloud-init completion, all core containers,
Filebeat mTLS output, the Elasticsearch EBS mount, access/GeoIP documents,
three dashboards, six enabled rules and all six alert IDs. It writes only
sanitized JSON/Markdown under ignored `observability/runtime/aws-evidence-*`.
Attach AWS Console/Kibana screenshots separately and never attach `.env`,
password files, certificates with private keys, cookies or Terraform state.

## Secrets and rotation

The Elasticsearch password is the deliberate host-side exception: bootstrap sets it to `0640:root` for the pinned bind-mounted service, inside the owner-only `monitor/` directory. The Kibana export helper accepts this exact mode/group only when that parent remains `0700`; other host-only passwords stay `0600`.

`.secrets/observability` is mode `0700`. Host-only passwords and the CA key remain `0600`; private runtime files are `0640` and group-scoped to the pinned image runtime identities. The Web client key remains `0600` and owned by Filebeat's numeric identity. Elasticsearch uses `ELASTIC_PASSWORD_FILE`. Kibana stores `elasticsearch.password` and all three encryption keys in `kibana.keystore`; Logstash stores `LOGSTASH_INTERNAL_PASSWORD` in `logstash.keystore`. Compose does not load a password environment file. The analyst password remains a separate file and is mounted read-only only into the screenshot container. The Spring Boot app receives only `ca.crt` and `siem-reader.password`; `flare_siem_reader` has read/view-metadata privileges and no Kibana application privileges.

Bootstrap is idempotent for a complete set and refuses partial or conflicting state. To rotate, stop Web/Filebeat and Monitor, archive only non-secret evidence, remove the entire `.secrets/observability` directory, rerun `bootstrap`, run `up`, then distribute only `.secrets/observability/web/` to Web. Never distribute `ca.key`, product keystores or Monitor password files.

## Pipeline and recovery

Filebeat has a 1 GB disk queue; Logstash has a 1 GB persistent queue. Keep their named volumes during ordinary `down` or restarts. A Monitor outage should be handled by restoring Logstash first, observing Filebeat drain, and confirming `trace.id` counts remain one. The access data stream retains seven days; parse errors retain three days. Invalid timestamp/status/bytes/duration/IP values are quarantined in `logs-nginx.parse_error-lab` with `flare.parse_error_reason`.

Public IPs receive City and ASN enrichment. Private, loopback, link-local, TEST-NET and reserved IPv4/IPv6 ranges receive `flare.source_ip_scope` and do not run GeoIP. Query values are redacted before ingestion; bodies, cookies, authorization headers, JWTs and CSRF values are outside the Nginx log allowlist.

Web log rotation creates a host-resolvable `root:root/0640` file, changes it to
the container contract `101:1000/0640`, and only then signals Nginx. A failed
ownership change or signal fails logrotate visibly. The scheduled runtime
workflow rotates while Filebeat is active and requires the events on both sides
of the rotation to arrive exactly once.

## Redis volume migration

Redis uses the declared project volume `redis-data`; losing it invalidates live
JWT sessions, OTPs and rate-limit state even though MySQL remains intact. A Web
host that still runs Redis on a legacy volume must perform the gated maintenance
cutover before deployment continues:

```bash
cd /opt/flare
COMPOSE_PROJECT_NAME=flare observability/scripts/migrate-redis-volume.sh check
COMPOSE_PROJECT_NAME=flare REDIS_VOLUME_MIGRATION_CONFIRM=yes \
  observability/scripts/migrate-redis-volume.sh prepare
COMPOSE_PROJECT_NAME=flare observability/scripts/migrate-redis-volume.sh verify
```

`prepare` stops Nginx/app writes, saves Redis, copies the RDB to the declared
volume and a separately named rollback volume, verifies checksums and a TTL
marker, then restarts services. Neither the legacy source nor rollback volume is
deleted automatically. If rollback is required, keep the named-volume Compose
declaration and run the explicit `rollback` mode with the same confirmation
variable.

## Kibana and evidence

`export-kibana-objects.sh` only accepts a loopback HTTP Kibana origin and an output path under the ignored `observability/runtime/` tree. It writes atomically with mode `0600`; `backup-kibana-before-import.sh` keeps the saved objects and detection-rule export under a private `0700` directory.

`setup-kibana.sh` creates the `flare-lab` space and data view, imports stable IDs with `overwrite=true`, validates three non-empty dashboards and six enabled one-minute rules, then writes an official 9.4.2 saved-object export under `observability/runtime/`. Run `export-kibana-objects.sh <path>` after editing objects in Kibana; do not hand-edit an official export.

The export helper accepts only a loopback HTTP Kibana origin and destinations under the ignored `observability/runtime/` tree. It requires the Elasticsearch password file to be owner-only and publishes exports atomically with mode `0600`; for pre-import protection, `backup-kibana-before-import.sh` stores dashboards and detection rules in a mode-`0700` directory under `private-backups/`.

The `flare_analyst` role is read-only for Discover, Dashboard, Maps and Security alerts. Evidence is captured with that user by a digest-pinned Playwright container and contains synthetic data only under `docs/evidence/local-elk/`.

## Troubleshooting

- Elasticsearch unhealthy: check file ownership/mode in `.secrets/observability/monitor`, then inspect `local-lab-logs.txt`; do not publish port 9200 as a workaround.
- Logstash configuration error: run `local-lab.sh validate`; the first Ruby/filter error is normally the actionable cause.
- Filebeat TLS error: ensure Web received the current `ca.crt`, client certificate and key, and that its output host is exactly `logstash:5044` locally.
- Empty dashboard: verify the data-stream time range, then rerun `setup-kibana.sh`; the import is idempotent.
- Queue recovery: do not use `down -v`; start Elasticsearch, Logstash, then Filebeat and verify drain by `trace.id`.
