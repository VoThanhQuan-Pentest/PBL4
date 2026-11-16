# Resource-safe SOC demo implementation checkpoint

Historical checkpoint. The current candidate removed OpenTelemetry on2026-11-16; Collector, trace API/UI and related deployment files described below are no longer included. V51 remains unchanged for migration-history compatibility. See `soc-demo-local-runbook.md` for current operation.

Baseline: `bbd1a4fab4395933e913dbb5101bbfb8246934a8`, schema48. Isolated branch: `codex/soc-demo-resource-safe`. Original dirty checkout and installed desktop remain untouched. EC2 remains stopped by user instruction; no AWS deployment, resize, production key provisioning or live soak was performed.

## Completed local implementation
- S0: isolated baseline; all new server features default OFF.
- S1: Web8/Monitor16 and sequential laptop profiles; bounded Compose memory/log caps; read-only resource watcher with restart latch, source-log pressure, fresh private Web/Monitor reports and guarded startup in default dry-run mode. No log/queue deletion or automatic infrastructure changes.
- S2–S4: additive V49 authoritative event/session identity; fixed inert decoy404 and seventh native ELK rule; verified alert ancestry pins the original source event and incident. Shared NAT does not select an account or session. Guest cases have no account response target.
- S5: durable validation runs, one-use private challenges, owner/version/idempotency enforcement and server-derived verdicts. JavaFX center launches bounded headed Chromium A1/A2/B1 contexts; human response occurs on the original incident. Lost challenge replies recover by GET without replaying a mutation. Secrets and browser state are excluded from IPC/artifacts.
- S6: V50 transactional UUID outbox and post-commit delivery sequence, bounded SSE replay/reset, session revalidation and fresh REST reconciliation preserving forms. Immediate stream header flush and narrow authenticated ASYNC completion handling verified.
- S7: V51 separates OTel identifiers from legacy request IDs. Manual allowlisted gateway/backend spans, private bounded Collector, create_doc-only writer, dedicated trace reader and JavaFX request path view. Public trace context is discarded at ingress; telemetry pressure stops sampling.
- S8: final backend verification and Linux package completed. Candidate includes backend JAR, Linux desktop archive, gateway binary, hashes and sanitized receipts. The previous installed desktop was not replaced.

## Verification evidence
- Backend final `verify`:886 tests,0 failures,0 errors,10 conditional skips. UTC JDBC row mapping is covered; schema44 restore/upgrade through51 was rehearsed on disposable data without Flyway repair/downgrade.
- Desktop packaged suite:47 tests,0 failures/errors,6 conditional skips. Packaged login stayed alive12s. The bundled Playwright runner passed the real headed localhost fixture:3 contexts, A1 original cookie retained after401, A2/B1 remain200, redacted stdout.
- Real HTTP SSE integration verifies immediate200, bounded operator quota, customer denial, committed invalidation and closure within15s after registry revocation. Database tests cover commit reordering, rollback and retention overflow.
- Native ELK9.4.2 fixture verifies all7 owned rules and real decoy source/session/original-case ancestry. Collector0.164.0→ES9.4.2 fixture verifies2 searchable parent/child spans, document deduplication, secret/event removal, create_doc-only writer and no OOM.
- Python resource/rule/tool tests:15 passed, including fully resolved Web/Monitor Compose overlays. Node protocol/privacy tests:4 passed.
- Final Maven OSV coordinate scan:148 runtime coordinates,0 findings. Go1.26.11/x-net0.62.0 module and final-binary govulncheck1.9.0:0 findings. npm audit:0 findings;104 registry signatures and51 attestations verified. These scans are not an exhaustive code/image security audit.

## Corrections made during verification
- Drained bounded browser probe bodies to release request slots; consumed fixture login JSON.
- Read DATETIME through JDBC LocalDateTime to avoid JVM timezone drift.
- Fixed duplicate supplementary groups when merging the resource-safe and AWS Web overlays; added a real Compose configuration regression test.
- Cleared child-process environment to an explicit display/home/cache allowlist.
- Patched aligned OpenTelemetry Java to1.67.0 for GHSA-ccrj-gw8r-854m; upgraded Go and x/net after advisory checks.
- Collector0.163.0 had no contrib image, so official0.164.0 is pinned by digest. The first Go source-analysis attempt exceeded only its disposable1.5GiB tool-container budget; module and binary audit then completed within the revised2GiB envelope.

## Unrun cloud gate (S9)
See `soc-demo-local-runbook.md`. Actual host baseline, restart ownership, safe existing retention, production keys/mappings and capacity must be inspected before enabling overlays. Monitor16 intentionally blocks an8GiB host. Resource overlays/watchers have not been installed on EC2. Real cloud browser/ELK acceptance and60-minute soak remain unrun because the user requested EC2 stay OFF. Local fixtures do not substitute for those gates.
