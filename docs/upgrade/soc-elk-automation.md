# ELK detection and automatic demo response

Baseline `47abf78`, schema51; isolated branch `codex/soc-elk-automation`. EC2 remains OFF. No deployment or production credential changes are authorized/performed here.

## Behavior
- 13 query/threshold rules on the existing Basic-compatible ELK stack, 1-minute cadence, max100 signals. SQLi/XSS/traversal use one bounded CRS4.25.0 PL1 summary per request, actual anomaly score and reviewed rule IDs. An apostrophe alone is not a HIGH SQLi signal.
- Separate LOGIN FAILURE from RATE_LIMITED; spraying/distinct-target detection requires existing private HMAC telemetry key. Missing coverage prevents arming.
- `soc.automation.enabled` defaults false. The optional soc-demo overlay maps `SOC_AUTOMATION_ENABLED`, also false by default. Enabling the flag does not itself arm enforcement.
- SOC explicitly chooses1–5 public IPs and a30-minute OBSERVE/ENFORCE demo. Scenarios: IP_BLOCK, AUTO_SESSION_REVOKE, MANUAL_SESSION_REVOKE. Protected management IPs are excluded. No CIDR, automatic account lock, fake SOC actor, automatic claim or closure.
- Canonical reviewed rule templates must be refreshed/published and enabled before arming. Rules ELK has Adopt template → existing preview → publish. Bounded count/cardinality tuning (maximum500) and shorter windows are allowed, while the documented response minima remain. Changed query/index/grouping, broader windows or external logic cannot arm enforcement. If the old `flare-lab-high-web-heuristic` exists, Rules ELK shows its retirement row: refresh, adopt the disabled template, preview and publish. The backend forbids re-enabling this retired ID; its revisions/history are retained. No Kibana admin account is needed. Bootstrap still preserves existing operator definitions and does not silently migrate their queries.
- Fixed sources and immutable evidence are rechecked. Limit500 source documents,25 candidates per5-second sweep,10 decisions/minute,20 active automatic blocks,1000 pending candidates. Replay cannot extend TTL. A changed revision pauses the demo.
- IP TTL2→5→10 minutes within one demo, only with new post-block evidence. Stop means no new decisions; existing IP TTLs continue. Reasoned release gives10-minute cooldown, with explicit audited reset for another test. Manual blocks remain independent. Revoked sessions are never resurrected.
- SQLi/XSS/traversal need3 distinct eligible requests/2min; scan6 requests and4 paths/2min; sensitive paths3 requests and2 paths/2min; HTTP60 requests/2min; brute force5 real failures/5min; spray6 failures and3 targets/5min. Alert-only: distributed failures, generic403,5xx, scanner UA and Guest decoy.
- Login's existing5 attempts/minute limits remain. For a spray demo spread attempts across two minutes;429 does not count as a password failure. Flood demonstration can send60 requests at2/s; this does not demonstrate volumetric DDoS protection.
- Block IP account context is now linked only by an exact source request/pinned event, including server-accepted validation observations. A nearby login sharing the same IP/time is no longer displayed as its actor. Missing identity stays unknown.
- IP blocking affects all users sharing the selected NAT. Single-session revocation affects only the authoritative source session.

## Interfaces and recovery
New SOC-only `/api/siem/v2/automation`: status; session start/read/stop/release-blocks; paginated decisions/detail/release/reset-cooldown; incident evidence; operation lookup. Mutations use request IDs/version/reason. Desktop preserves automation request IDs, uses GET after an uncertain result and never automatically replays a mutation. Evidence responses contain no body/cookies/raw tokens.

Validation adds AUTO_SESSION_REVOKE and AUTO_IP_BLOCK while preserving SESSION_REVOKE/GUEST. First arm a matching ENFORCE demo, then start validation as that operator. A1/A2 share one fixture account;B1 is the second account. The IP scenario sends3 fixed inert SQLi-shaped requests to the validation probe; no vulnerable SQL execution is introduced. The backend alone computes PASS. A gateway403 requires a one-use challenge hash, actual gateway event, matching IP/policy/ACK and decision. A missing cookie or arbitrary client-reported403 is insufficient.

## Verification and delivery gates
Run resource preflight, focused tests, native ELK acceptance, full backend verification, desktop tests/package and headed browser fixtures sequentially. Never start ELK plus a full build plus Chromium together on the16GiB laptop. New schema52 is additive; preserve the session-registry enforcement floor when rolling back code.

Native fixtures use loopback-only plaintext test transport injected in the test class; production Elasticsearch still requires HTTPS and its trusted CA. Browser IPC fixtures do not substitute for real AWS acceptance. Deployment, real EC2 browser acceptance and60-minute cloud soak remain a separate approved stage.

## Local delivery checkpoint

Implementation and packaging are local on the isolated branch. Verification receipts accompany the immutable release directory:

- Backend:925 tests,0 failures/errors,12 conditional skips. Database/JWT coverage includes OBSERVE, revision changes, ACK/release, one-use gateway proof, single-session isolation and exact-request account attribution without a nearby same-IP actor. UTC-focused verification also passed.
- Desktop:48 tests,0 failures/errors,6 conditional skips; packaged Linux application displayed its login screen. Three headed browser fixtures passed for manual revocation, automatic revocation and automatic IP blocking, preserving the original cookies across3 isolated contexts.
- Native ELK9.4.2:4 acceptance tests passed, including all13 preview/publish/restore definitions, actual CRS alert to durable SYSTEM IP decision, decoy ancestry and source-session revocation with A1 rejected while A2/B1 remained authenticated. Gateway ACK in this fixture is simulated; it does not establish deployed network enforcement.
- Real offline Logstash:6 cases passed, including4 malformed inputs quarantined and privacy checks. Go gateway tests,16 Python tests and4 Node protocol tests passed.

The browser fixtures use a local fixture site; they are separate from native ELK acceptance. Real EC2 browser acceptance and the60-minute cloud soak have not run. Automatic enforcement defaults OFF. EC2 was not started, and the original checkout, installed desktop and AWS were untouched. Source commit, artifact hashes and dependency-audit results are recorded in the release manifest; check `SHA256SUMS` before using the artifacts.

## Local soak follow-up — 2026-11-15

Run `SOC_RULE_LIVE_SOAK=true python3 observability/scripts/verify-soc-rules-local.py` to opt into the real-time test. It uses a new disposable ELK project, temporary credentials and MySQL/Redis fixtures; never AWS. Startup readiness is mandatory; the runner aborts on less than2GiB available RAM, less than30GiB disk, or an ELK container stop/restart/OOM.

The local native backend/ELK soak completed3600 continuous seconds and241 checks. Exactly one decision remained after repeated source-alert replay; the2-minute block expired and the30-minute demo expired to OFF. Minimum available RAM was6.17GiB; maximum observed backend test JVM heap was254.8MiB. All5 native tests, including the soak, passed.

Log review also exposed an unconfigured fixture export directory: the scheduled security-event outbox worker attempted `/var/log/flare` and logged1620 retry warnings. The fixture now writes to its owned temporary directory, and every native test asserts that the outbox drains. A separate rerun passed all4 native tests (the hourly test was intentionally skipped), with zero export warnings. The corrected outbox path has not undergone another60-minute soak. This is a fixture correction, not a production configuration change.

This soak covers in-process backend health, JDBC/Elasticsearch connectivity, replay idempotency and real-time expiry. Gateway ACK is simulated; deployed gateway enforcement, desktop/network session stability and full Filebeat/Logstash ingestion are outside this soak. Containers were cleaned up; EC2 was not started and nothing was deployed. The existing release artifacts remain unchanged.

## OpenTelemetry removal — 2026-11-16

The current candidate removes OTel instrumentation/dependencies, Collector and trace API/UI. Request IDs, `SiemAuthTelemetry`, security events, evidence, automation and validation remain. V51 and historical data are preserved, so schema remains52. Existing immutable release artifacts/receipts predate this removal; use the new package and manifest for the current candidate. No EC2 start/deployment, Monitor8 implementation, cadence change or decoy expansion is included in this removal.

Removal verification: clean backend921 tests/0 errors/13 conditional skips; packaged desktop48/0 errors/6 conditional skips; Go20 and operator/config16 tests passed. JAR runtime libraries and gateway module graph contain no OpenTelemetry. Packaged desktop login smoke and8 real gateway-binary/headed-Chromium checks passed; the latter uses a local policy/upstream fixture, with no deployed Spring backend, Redis or TLS acceptance. No cloud tests or soak were rerun.
