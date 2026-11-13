# Local SIEM upgrade — schema 42 to 43

This release removes AI/UEBA processing from the SOC runtime and consolidates
analyst access into one `SOC` role. The SOC queue and response actions use
deterministic ELK and server-auth evidence. `Admin`, OTP, session revocation,
account isolation, gateway controls and raw authentication events remain.

V43 archives AI records before dropping their tables and model state. It also
moves approved response controls attached to AI incidents into audited generic
MANUAL cases. Existing accounts keep their IDs and password hashes; the
migration sets their canonical role and advances `auth_version`, so every user
must sign in again.

## Upgrade an existing local lab

Use the local lab's pinned Compose project and database. Do not run `down -v`,
restore over the live database, prune Docker resources, or start an older app
binary after V43.

```bash
# Creates a private, full SQL backup; stops the app and any old AI writer;
# exports AI rows/model files and removes only the archived AI runtime assets.
observability/scripts/local-lab.sh archive-v43

# Rebuilds the current app and applies V43 through Flyway.
observability/scripts/local-lab.sh up

# Checks schema 43 and SOC runtime after the migration.
observability/scripts/local-lab.sh verify
```

`archive-v43` leaves MySQL and the observability services running so the
exporter can read a consistent database after the app and old workers stop. It
stores the full SQL backup and checksum-bound AI archive under the private,
ignored `observability/runtime/private-backups/` directory. The model volume
and matching AI runtime files are removed only after the private archive and
receipt have been written. If the archive step fails, the lab stays stopped at
the app and the database remains on schema 42; fix the reported gate before
retrying. Do not share the backup, archive or credential files.

The archive receipt is short-lived and bound to its source schema, table counts,
incident IDs and payload checksums. V43 refuses to proceed if the data changed
after export, a receipt is missing or stale, a containment action is pending or
failed, a gateway signature transition is in flight, an active signature lacks
approval/test proof, or an active IP block lacks gateway acknowledgement.
Resolve those operational states and create a fresh archive before retrying.

For a database with no AI rows and only the default disabled legacy policy,
V43 permits migration without an archive. The normal `archive-v43` procedure
still takes the full SQL backup first.

## Verification and recovery

After `up`, confirm Flyway reached V43, one `SOC` account can access the queue,
Admin remains separate, authentication evidence is present, OTP/session
protections work, response actions receive gateway acknowledgement, and the
ELK/Filebeat path is healthy. `verify` is the local acceptance gate.

Before V43 starts, an aborted migration leaves schema/data unchanged. Once V43
starts, MySQL DDL is not an atomic rollback. If migration or readiness fails,
keep the app stopped, preserve failure evidence, and restore the full schema-42
backup together with the matching old application release in a maintenance
window. Advance session versions as needed before reopening traffic. Never run
the old app against schema 43.

## Desktop client

The JavaFX client now uses a single SOC incident queue and no longer exposes
model training, account watchlists or post-login decisions. The default API is
`http://127.0.0.1:8089` through the recovery listener; the Web and Kibana
endpoints remain `http://127.0.0.1:8088` and `http://127.0.0.1:5601`.
