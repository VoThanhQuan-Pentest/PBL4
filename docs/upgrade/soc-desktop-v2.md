# SOC Desktop 2.0 — implementation and rollout

Baseline: `e728739`, schema 44. Branch: `codex/soc-desktop-v2`.
The original project checkout and installed desktop remain intact. AWS Web and Monitor are stopped by user request. This branch does not start instances or apply infrastructure.

## Delivered behavior

- Additive `/api/siem/v2` APIs; existing incident/authentication wire contracts remain compatible with the installed desktop.
- Cursor catch-up resumes persisted progress in six-hour windows, with ten-minute overlap, at most 20 pages of 500 results per poll and a 20-second work budget. Unfinished windows replay after restart; duplicate alerts remain idempotent.
- Closed cases retain conclusion, assignee and history. New activity after closure creates a new incident with `previous_incident_id`; late historical evidence does not reopen the original.
- Immutable evidence snapshots contain allowlisted fields and a canonical SHA-256 checksum. Each snapshot is at most 32 KiB; investigation reads at most 100 snapshots and 1 MiB of content. `has_more_snapshots` reports truncation. Response evidence is pinned against the existing purge.
- Manual investigation groups support versioned, audited, idempotent membership. One incident belongs to at most one group; each group holds at most 100 incidents. Grouping does not change assignment/status.
- Session registry records opaque IDs, timestamps, IP and coarse browser family, never a public token/fingerprint. Incident-scoped revoke-one requires claiming the case and a server-validated response account. Revoke-all still increments the account generation.
- Login and account changes serialize on the account row. Redis cleanup removes only captured session members after commit; a new login survives delayed cleanup. Persisted revocations remain enforced even when rollout flags are later turned off.
- Linux JavaFX adds compact investigation/session panes, Rules ELK, explicit SSM diagnostics, single-flight refresh/backoff and private recovery metadata for uncertain writes. Investigation notes/reason/conclusion/selected account survive detail refresh.
- Six owned ELK templates support typed threshold/window/severity/enable and literal IP/CIDR/path exceptions. Immutable drafts require recent successful native preview before publication. Publication reads the current rule, rejects drift, writes and verifies readback. Lost replies remain UNKNOWN and are reconciled before retry. Restore creates a new draft and requires preview again.
- Bootstrap imports only missing Kibana objects/rules; existing operator thresholds, disabled state and dashboards are preserved.

There is no SOC Web, AI, tiered SOC role, signatures menu, automatic IP banning, reports/export feature, Windows package, Admin/Health menu or log timeline tab.

## API contract

All v2 routes require existing SOC/Admin authorization. All mutations retain CSRF protection. Mutation request IDs are opaque 8–64 character identifiers; reuse with different intent fails. Conflicting versions require refresh. Operation lookup is scoped to the actor and reports UNKNOWN rather than inferring success.

| Route suffix under `/api/siem/v2` | Purpose |
| --- | --- |
| `GET /pipeline-health` | Distinguishes disabled pipeline, unavailable ELK, stale sync and catch-up; reports export backlog and response rollout state |
| `GET /incidents/{id}/investigation` | Retained evidence, case lineage and groups |
| `GET /incidents/{id}/accounts/{account}/sessions` | Observed sessions; page/size bounded to 100 |
| `POST /incidents/{id}/sessions/{session}/revoke` | Version/request ID/reason/target account required |
| `GET/POST /groups`, `GET /groups/{id}`, `POST /groups/{id}/members` | Paged groups, create, link/unlink |
| `POST /ip-blocks`, `GET /operations/{request}` | Idempotent manual IP creation and response reconciliation; gateway ACK remains separate |
| `GET /rules`, `GET /rules/{id}/revisions`, `GET /rules/{id}/jobs` | Six catalogs; last 100 revisions/jobs per rule |
| `POST /rules/{id}/drafts`, `POST /rules/{id}/refresh` | Typed draft and audited native configuration read |
| `POST /rules/revisions/{id}/preview`, `/publish`, `/restore` | Queued preview/publication; immutable restore-to-draft |
| `POST /rules/jobs/{id}/reconcile` | Audited reconciliation of uncertain publication |

Preview accepts a UTC end within the last seven days and 1–1440 minutes. Execution splits into at most 60-minute native calls with a 60-second overall budget. Partial/warning/error/aborted/schema-mismatched previews fail. A successful preview expires after one hour. Five unresolved jobs maximum; one native job runs at a time. Definitions are capped at 32 KiB, publisher responses at 1 MiB. Unknown external rule logic is rejected for explicit review.

Session metadata expires 30 days after token expiry in batches of 500/hour; rows referenced by response audit are retained. Revocation tombstones are never purged before token expiry. Metadata describes observed sessions, including still-valid legacy tokens observed after upgrade; it is not a claim of complete historical coverage.

## Local verification

Commands (run from this worktree):

```sh
mvn -B -q -f backend/pom.xml verify
xvfb-run -a -s '-screen 0 1920x1080x24' mvn -B -q -f desktop-client/pom.xml verify
python3 -m unittest observability.tests.test_soc_v2_tools observability.tests.test_aws_delivery
python3 observability/scripts/verify-soc-rules-local.py
terraform -chdir=terraform fmt -check
terraform -chdir=terraform init -backend=false -input=false -lockfile=readonly
terraform -chdir=terraform validate
```

Native ELK verification includes denial of cluster role administration and access to another Kibana space with the scoped publisher key. It uses a disposable random Docker project and pinned ELK 9.4.2 images, loopback-only ports, fixture credentials and no production paths. It removes only its own project/data. The ordinary test run skips AWS/browser/soak gates that require an explicitly supplied environment. Frozen desktop compatibility can be exercised with `-Dsoc.frozen.desktop.dir=/absolute/old-image/lib/app -Dtest=SocDesktopV2IntegrationTest`.

## Rollout sequence — requires permission to restart EC2

1. Finish the local candidate, record source/artifact hashes and all test receipts. Keep both EC2 stopped until permission to resume cloud work.
2. Start the existing Web and Monitor only. Inspect SSM health and resolve the **actual** service wrapper, Compose files, environment paths and images. Current known wrapper is `/srv/flare/deploy/flare-compose`, project `flare-server`; old `/opt/flare` scripts are archival and must not be run blindly.
3. Capture schema version, migration checksums, current image digests, installed desktop/launcher/unit and effective Compose configuration in a private release receipt. Do not print credentials.
4. Stop application writers, take a consistent schema-44 database backup and checksum; rehearse restore into an isolated database. Preserve EBS/volumes, Redis and ELK storage. Do not use Flyway repair or edit applied migrations.
5. Deploy the candidate backend with observation/enforcement/publisher flags **false**. Flyway adds V45–V48. Verify old desktop login, queue, History, claim/close, manual IP and account responses before installing the new desktop.
6. Enable session observation only. Verify legacy token observation and metadata bounds without exposing fingerprints. Investigate database/export load before enabling new responses.
7. Prepare the private publisher transport: run `bootstrap-rule-control-tls.sh` once against the resolved observability secrets root; it creates only new leaf material and refuses overwrite. Copy only the new Web leaf directory to Web. Set those new directories/files to the appropriate runtime UID (`10001`); leave existing credentials untouched.
8. Run `provision-soc-rule-publisher.py --secrets-root /absolute/resolved/observability-secrets` on Monitor to provision a **new separate scoped publisher API key** (180-day expiry), with source-index read privileges and only the necessary rule/preview/alert privileges in the `flare-lab` space. Never mount the `elastic` password or the existing SIEM reader credential as publisher. Test denied access outside that scope. A rule executes with its editor's privileges, so preview, publish/readback and actual alert generation must all pass before enabling publishing. See [Elastic rule authorization](https://www.elastic.co/docs/solutions/security/detect-and-alert/detection-rule-concepts) and [9.4 detection privileges](https://www.elastic.co/docs/solutions/security/detect-and-alert/detections-privileges).
9. Apply only the reviewed optional Web→Monitor security-group rule on 5643. Activate `docker-compose.rule-control.yml` on Monitor and `docker-compose.rule-publisher-web.yml` on Web using resolved paths. The listener binds the private IP, requires mTLS and allows only detection-rule paths. No public ingress. Verify rejection without a client certificate and access to unrelated paths/methods.
10. Add `docker-compose.soc-v2.yml` to the resolved Web release list. After compatibility/backup gates pass, set observation/enforcement true and verify A1/A2/B1 on separate real browser sessions: revoke A1, preserve A2/B1; revoke-all then re-login; lock/unlock account; confirm old sessions remain rejected after unlock and reconnect.
11. Enable publisher, native preview/publish/restore one rule at a time, verify actual alerts and keep all automatic actions empty. Verify Kibana bootstrap preserves custom values.
12. Install the Linux candidate beside the previous image, preserve the old launcher/unit, switch the stable symlink atomically and register the packaged tunnel helper. The installer reloads the unit without starting EC2. Use `bin/flare-soc-launcher` as the desktop entry point.
13. Run real browser/JavaFX end-to-end acceptance at 1366×768 and 1920×1080, disconnect/reconnect SSM, lost-write reconciliation, sustained refresh/ingestion soak (60 minutes) and resource checks. Mark cloud readiness only after receipts exist.
14. Record final image/artifact/config hashes and restore point. Stop the two EC2 again after acceptance if the user retains the cost-saving preference. Keep storage intact.

## Rollback rules

- Before single-session enforcement has ever been used: restore the previous backend only after checking additive-schema compatibility and preserving the migration history. Never downgrade the database in place.
- **After a single session has been revoked:** rollback must retain the v2 registry enforcement code until every affected JWT has expired. Disabling rollout flags in this candidate retains existing tombstone checks. The schema-44 binary does not enforce these tombstones and is not a safe immediate rollback target.
- Before deploying an older binary, either wait for all affected JWT expiries or, while still on the compatible binary, increment auth_version for affected accounts under lock and verify all prior tokens denied. Obtain approval for any broader forced logout.
- Use the previous verified rule revision through restore → preview → publish; retain job/operation audit. A timed-out write is UNKNOWN until readback, never automatically reported as success.
- Restoring a database backup is a separately approved recovery action with a known data-loss window; the local restore rehearsal does not authorize overwriting production data.

## Completion boundary

Local implementation/test receipts and candidate packaging are recorded below as they finish. Production deployment, scoped-key verification, real browser acceptance and the 60-minute cloud soak remain gated by permission to start the stopped EC2. No zero-defect guarantee is claimed.


## Local receipts — 2026-11-14

- Backend full `verify` passed; focused evidence/ingestion/session compatibility gate passed after the final bounds change. Combined reports: 862 cases, 854 passed, 8 optional environment-dependent skips, zero failures/errors.
- Packaged desktop: 46 cases, 40 passed, 6 opt-in live/soak skips, zero failures/errors. The final executable displayed login and remained alive for 12 seconds under Xvfb.
- Operator tools: 23 tests passed, including actual mTLS Nginx rejection without a client certificate, path/method restriction, fresh certificate generation and no-overwrite behavior.
- ELK 9.4.2: all six rules preview/publish/readback/restore passed with the scoped publisher key; cluster role administration and another space were denied. A second bootstrap preserved a modified threshold and disabled state.
- Schema-44 SQL backup was restored into an isolated MySQL database, then V45–V48 applied and revalidated without changing preserved identity/checkpoint values.
- Installed schema-44 desktop binary parsed the candidate incident wire response through its own class loader and dependencies.
- JavaFX layout checked at 1366×768 and 1920×1080; Terraform format/validate passed; applied migrations remain unchanged.
- AWS read-only preflight confirmed both existing instances stopped and the current AWS session valid. No EC2 start, deployment, production key provisioning or storage mutation occurred.

These receipts establish a local candidate. The cloud/browser/60-minute soak gates above remain pending.
