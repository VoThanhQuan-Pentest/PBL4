# Local SOC demo candidate

EC2 stays stopped. These instructions do not authorize deployment, instance resizing, production key creation or live traffic. The installed previous desktop is retained. All new server features default OFF.

## Features
- Readiness checks both Web and Monitor, with reports at most15s old. Missing data blocks a new demo. Monitor16 profile deliberately refuses an8GiB host.
- Host probe checks available RAM, disk headroom, sustained CPU, required running services, container restart/OOM and producer log size. It never deletes logs, queues, volumes or images. An unexpected restart remains latched until an operator investigates and explicitly rebaselines the private health state.
- Startup checker validates the actual resolved Compose wrapper, all service memory caps, required services, restart policy and bounded Docker logs. Default mode only checks; `--apply` starts that wrapper and is a deployment action.
- Fixed inert GET `/api/demo/decoy-admin-backup` returns404/no-store. A server-authored event feeds the owned native decoy ELK rule. Direct source ancestry and registry session ID select the response target. Shared NAT is not a session identity.
- Validation center uses one headed Chromium and three isolated contexts: A1/A2 same account, B1 another account. Guest scenario has no response account. Claim and revoke the original incident manually. Backend alone computes the verdict from durable observations and the committed response ledger.
- SSE contains bounded invalidations, not incident bodies. Transactional outbox UUIDs become delivery sequences only after commit. Reconnect replays or resets to fresh REST snapshots; forms are preserved. Role/session checks recur within15s. REST fallback remains30s.
- OpenTelemetry and the request-trace UI have been removed. Gateway-authored request IDs, security events, audit and session evidence remain independent. No Collector or trace reader/writer keys are required.

## Local prerequisites and verification
Node must be available at `/usr/bin/node`; tested with24.18.0. Playwright is pinned to1.61.1. The Linux package includes the three Playwright JS dependency directories; browser binaries remain in the current user's Playwright cache. There is no runtime npm/npx download.

From `frontend`, bootstrap using the existing lockfile with `npm ci --ignore-scripts`. Review the pinned Playwright CLI before an explicit `./node_modules/.bin/playwright install chromium --no-shell` if the browser is absent. The browser fixture uses disposable localhost credentials and does not prove a live SOC/ELK browser flow.

Run stages separately, checking memory before each:
1. `python3 observability/scripts/soc-resource-guard.py --profile local-build --phase startup`
2. Python resource/manifest tests and Node protocol tests.
3. Backend tests with `JAVA_TOOL_OPTIONS=-Xmx768m FLARE_CONTROLLED_ACTION_TRIAL=true mvn -f backend/pom.xml -Dspring.test.context.cache.maxSize=3 verify`.
4. Native ELK fixture: `python3 observability/scripts/verify-soc-rules-local.py`; it uses a random disposable Compose project and loopback ports.
5. After stopping test containers/builds: `xvfb-run -a node frontend/scripts/soc-demo/runner-fixture.mjs`.
6. Desktop tests/package: use `JAVA_TOOL_OPTIONS=-Xmx768m xvfb-run -a bash desktop-client/scripts/package-linux.sh`.

Do not run the whole application stack, native ELK fixture and Chromium together on the16GiB laptop. Do not store large build artifacts on `/tmp` (tmpfs). No Docker pruning is part of this workflow.

## Real-browser fixture credentials
For a future approved live demo, prepare two dedicated customer accounts on the server. Configure their usernames server-side as `soc.demo.fixture-user-a` and `soc.demo.fixture-user-b`; callers cannot supply arbitrary account targets.

The operator selects a private absolute file, owned by the desktop user, mode0600, at most4096 bytes:

```json
{"origin":"https://app.flarefitness.site","A":{"username":"<fixture A>","password":"<private password>"},"B":{"username":"<fixture B>","password":"<private password>"}}
```

Never commit or package that file. Passwords, cookies, raw JWTs, challenge nonces and SOC tokens must not enter receipts, traces, screenshots, videos or IPC output. Closing the center stops its own browser and attempts to cancel its own active run. It does not reverse a real SOC response. A restarted desktop can read the old run but cannot silently recreate its original browser sessions.

## Future cloud gate
Before any EC2 start, obtain the separate approval required by the existing user instruction. The first boot is a baseline window: legacy Docker/systemd restart settings may still launch the old stack. Do not add new images, migrations or load until the actual wrapper/project, RAM, disks, data mount, queues and restart owners are inspected.

1. Inspect the real `/srv/flare/deploy/flare-compose` wrapper; do not substitute old `/opt/flare` examples. Back up and rehearse schema44→48→49–51 on disposable clones. Never use Flyway repair or an in-place downgrade.
2. Compare measured capacity against the selected resource profile. Any paid RAM/storage change requires separate approval; this candidate never resizes an instance.
3. Prepare the new dedicated validation HMAC key (32 bytes,0600, refuse overwrite) and the revised rule-publisher scope. Precreate security/prevention mappings and data streams before producers. Existing credentials are not reused for another privilege; no trace keys are needed.
4. Mount each credential only into its consumer. Public CA material may be reused. Resolve service UID/GID and verify access. Resource report directories must be root-owned and not group-writable; use a dedicated read group (candidate10001), mode2750, so atomic0640 report files remain readable through a directory bind mount. Never bind a single report inode: atomic replacement must remain visible.
5. Start the reviewed wrapper only after `soc-guarded-start.py` passes. Start the resource watcher after the approved baseline, with `--watch --state <private state> --report <private report>`, the actual container names and producer-only `--log-path` directories. Monitor additionally needs the real independently mounted `--elastic-path`. Omitted required inventory/log paths yield UNKNOWN/BLOCKED.
6. The private mTLS rule-control endpoint serves `/internal/resource-readiness` from the Monitor's read-only report directory. It does not need a Kibana API key for this GET. Both reports must be fresh before validation starts.
7. Include optional overlays deliberately: `soc-v2` for session flags/decoy/SSE; `soc-demo` for validation/key/fixture names; resource-safe Web/Monitor for caps. Do not include the removed OTel overlay. All new feature flags stay OFF until their gate passes.
8. Verify persistent Filebeat/Logstash queues and existing logrotate/retention ownership. Source-log pressure blocks new demos; this candidate does not purge unshipped logs. Do not blindly apply old `/opt/flare` rotation paths or delete queues to turn health green.
9. Run real A1/A2/B1 and guest acceptance, native detection latency, SSE expiry/replay and resource-pressure scenarios. Then a60-minute soak. Stop the two EC2 afterward as authorized, preserving storage.

After the first single-session revocation, rollback must retain the v2 registry enforcement floor until old tokens expire or a separately approved account-wide generation revocation is performed. Feature flags must not resurrect revoked sessions. Feed epoch toggles assume a quiesced single-backend restart; do not use this rollout as an unreviewed multi-replica deployment.

## Evidence and limits
Local receipts live under `observability/runtime/` and Maven `target/`; packaged candidate manifests must include hashes and actual test counts. Native fixtures and the local browser fixture are distinct evidence. They do not replace the unrun cloud/browser integration and60-minute soak.

## OpenTelemetry removal — 2026-11-16

The candidate no longer includes the Java/Go SDKs, exporter, Collector deployment, trace reader API or request-trace button. The Web resource budget releases the Collector's256MiB allocation; this is a configured budget reduction, not a measured claim about Monitor RAM. `SiemAuthTelemetry`, request IDs, security-event outbox, SSE and session evidence remain. Applied V51 migration/checksums and historical database/index data are preserved; unused historical columns do not start tracing. No new destructive migration, cloud change or installed-desktop replacement is part of this removal.

## Historical dependency audit context

Go1.26.11 and x/net0.62.0 remain pinned. Previous OTel/Collector acceptance receipts belong to the pre-removal candidate and do not describe the current package.

Go module and final-binary audits are the completed low-memory advisory gates. The first symbol-analysis attempt exceeded its disposable1.5GiB tool-container budget; it did not crash the laptop or an application service. Runtime/container-image CI scanning and real cloud acceptance remain separate release gates; do not describe module-coordinate scans as exhaustive code or image audits.
