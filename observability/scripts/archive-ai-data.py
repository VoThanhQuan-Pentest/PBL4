#!/usr/bin/env python3
"""Export schema-42 AI tables and AI-linked incident records before V43 cleanup.

Run on the AWS Web host from /opt/flare, or use --environment local, after
stopping the old application and AI workers. The archive and receipt are
private; SQL, credentials and row data are never printed.
"""
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import uuid
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parents[2]
COMPOSE = ROOT / "observability/scripts/aws-compose.sh"
ARCHIVE_ROOT = ROOT / "observability/runtime/private-backups/ai-archives"
RUNTIME_ROOT = ROOT / "observability/runtime"
MYSQL_IMAGE = "mysql:8.4@sha256:c831a0f11348d402b43d77453e17d770be2eef356615a2823fe0f5a0d6c8b9af"
ENVIRONMENT = "aws"
COMPOSE_ARGS = None
COMPOSE_PROJECT = "flare"
MODEL_VOLUME = "flare_ueba-model-data"
AI_TABLES = (
    "siem_account_behavior_windows",
    "siem_ueba_model_jobs",
    "siem_ueba_shadow_runs",
    "siem_ueba_shadow_deliveries",
    "siem_postlogin_policy",
    "siem_postlogin_decisions",
    "siem_postlogin_holds",
    "siem_postlogin_reviews",
    "siem_shadow_assessments",
)
INCIDENT_TABLES = (
    ("siem_incidents", "id"),
    ("siem_incident_notes", "incident_id"),
    ("siem_incident_history", "incident_id"),
    ("siem_alert_refs", "incident_id"),
    ("siem_evidence_refs", "incident_id"),
    ("siem_auth_findings", "incident_id"),
    ("siem_auth_finding_events", "finding_id"),
    ("siem_containment_actions", "incident_id"),
    ("siem_response_actions", "incident_id"),
    ("siem_ip_blocks", "incident_id"),
    ("siem_recurrence_episodes", "incident_id"),
    ("siem_attack_signatures", "source_incident_id"),
    ("siem_response_requests", "target_id"),
)
ID_RE = re.compile(r"[A-Za-z0-9._:-]{1,64}\Z")
FILE_RE = re.compile(r"ai-archive-\d{8}T\d{6}Z-[0-9a-f]{12}\.sql\.gz\Z")


def run(command, *, input_data=None, check=True):
    try:
        result = subprocess.run(command, input=input_data, capture_output=True, timeout=1800)
    except (OSError, subprocess.SubprocessError):
        raise RuntimeError("LOCAL_TOOL_FAILURE") from None
    if check and result.returncode:
        raise RuntimeError("PRIVATE_DATABASE_COMMAND_FAILED")
    return result


def compose(*args):
    return [*COMPOSE_ARGS, *args]


def ensure_private_directory():
    global COMPOSE_ARGS, COMPOSE_PROJECT, MODEL_VOLUME
    if ENVIRONMENT == "aws":
        if ROOT != Path("/opt/flare") or not Path("/opt/flare/.env").is_file():
            raise RuntimeError("AWS_WEB_DEPLOYMENT_ROOT_REQUIRED")
        marker = run(["grep", "-qx", "FLARE_ENVIRONMENT=aws-lab", "/opt/flare/.env"], check=False)
        if marker.returncode:
            raise RuntimeError("AWS_LAB_ENVIRONMENT_REQUIRED")
        if not COMPOSE.is_file() or COMPOSE.is_symlink():
            raise RuntimeError("AWS_COMPOSE_ENTRYPOINT_INVALID")
        COMPOSE_ARGS = [str(COMPOSE), "web"]
        COMPOSE_PROJECT = "flare"
        MODEL_VOLUME = "flare_ueba-model-data"
    elif ENVIRONMENT == "server":
        if ROOT != Path("/srv/flare/repo"):
            raise RuntimeError("EXISTING_SERVER_ROOT_REQUIRED")
        wrapper = Path("/srv/flare/deploy/flare-compose")
        if not wrapper.is_file() or wrapper.is_symlink():
            raise RuntimeError("EXISTING_SERVER_COMPOSE_REQUIRED")
        COMPOSE_ARGS = [str(wrapper)]
        COMPOSE_PROJECT = "flare-server"
        MODEL_VOLUME = "flare-server_ueba-model-data"
    else:
        env_file = ROOT / ".env.e2e.example"
        if not env_file.is_file():
            raise RuntimeError("LOCAL_E2E_ENVIRONMENT_REQUIRED")
        COMPOSE_PROJECT = "flare-local-elk"
        MODEL_VOLUME = "flare-local-elk_ueba-model-data"
        os.environ.setdefault("OBSERVABILITY_ROOT_DIR", str(ROOT))
        os.environ.setdefault("FILEBEAT_CERTS_DIR", str(ROOT / ".secrets/observability/web"))
        COMPOSE_ARGS = ["docker", "compose", "--env-file", str(env_file), "--project-name", COMPOSE_PROJECT,
                        "--profile", "observability"]
        for compose_file in (ROOT / "docker-compose.yml", ROOT / "docker-compose.e2e.yml",
                             ROOT / "observability/docker-compose.monitor.yml", ROOT / "observability/docker-compose.local.yml"):
            COMPOSE_ARGS.extend(("-f", str(compose_file)))
    ARCHIVE_ROOT.mkdir(parents=True, exist_ok=True, mode=0o700)
    if ARCHIVE_ROOT.is_symlink() or not ARCHIVE_ROOT.is_dir():
        raise RuntimeError("PRIVATE_ARCHIVE_DIRECTORY_INVALID")
    os.chmod(ARCHIVE_ROOT, 0o700)
    info = ARCHIVE_ROOT.stat()
    if info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise RuntimeError("PRIVATE_ARCHIVE_DIRECTORY_PERMISSIONS_INVALID")


def ensure_writers_stopped():
    for service in ("app", "ueba-worker", "postlogin-worker"):
        result = run(["docker", "ps", "-q", "--filter", f"label=com.docker.compose.project={COMPOSE_PROJECT}",
                      "--filter", f"label=com.docker.compose.service={service}"], check=True)
        if result.stdout.strip():
            raise RuntimeError("STOP_APPLICATION_AND_AI_WORKERS_BEFORE_ARCHIVE")


def sha256_file(path):
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def export_model_volume(base_name):
    listed = run(["docker", "volume", "ls", "-q", "--filter", f"name=^{MODEL_VOLUME}$"])
    if not listed.stdout.decode().strip():
        return None
    inspected = json.loads(run(["docker", "volume", "inspect", MODEL_VOLUME]).stdout)
    if len(inspected) != 1:
        raise RuntimeError("MODEL_VOLUME_IDENTITY_INVALID")
    labels = inspected[0].get("Labels") or {}
    expected_project = COMPOSE_PROJECT
    expected_volume = "ueba-model-data"
    if (labels.get("com.docker.compose.project") != expected_project
            or labels.get("com.docker.compose.volume") != "ueba-model-data"):
        raise RuntimeError("MODEL_VOLUME_OWNERSHIP_INVALID")
    active = run(["docker", "ps", "-q", "--filter", f"volume={MODEL_VOLUME}"])
    if active.stdout.strip():
        raise RuntimeError("MODEL_VOLUME_WRITER_MUST_BE_STOPPED")
    file_name = base_name + ".model-volume.tar.gz"
    partial = ARCHIVE_ROOT / (file_name + ".partial")
    final = ARCHIVE_ROOT / file_name
    if any(path.exists() or path.is_symlink() for path in (partial, final)):
        raise RuntimeError("MODEL_ARCHIVE_ALREADY_EXISTS")
    out_path = f"/out/{file_name}.partial"
    command = ["docker", "run", "--rm", "--pull=never", "--network", "none",
               "--memory", "256m", "--memory-swap", "256m", "--cpus", "0.25", "--pids-limit", "64",
               "--user", "0:0", "--mount", f"type=volume,src={MODEL_VOLUME},dst=/source,readonly",
               "--mount", f"type=bind,src={ARCHIVE_ROOT},dst=/out",
               "--entrypoint", "sh", MYSQL_IMAGE, "-ceu",
               f"tar -C /source -czf {sh_quote(out_path)} . && chown {os.getuid()}:{os.getgid()} {sh_quote(out_path)}"]
    run(command)
    if not partial.is_file() or partial.is_symlink():
        raise RuntimeError("MODEL_ARCHIVE_OUTPUT_MISSING")
    with gzip.open(partial, "rb") as check:
        while check.read(1024 * 1024):
            pass
    os.chmod(partial, 0o600)
    partial.rename(final)
    return {"file_name": file_name, "sha256": sha256_file(final), "bytes": final.stat().st_size}


def export_runtime_data(base_name):
    archive_base = RUNTIME_ROOT
    if ENVIRONMENT == "server":
        archive_base = Path("/srv/flare/deploy")
        selected = [archive_base / "runtime-portable"]
        selected.extend(sorted((archive_base / "runtime").glob("auth-shadow-*")))
        selected.append(archive_base / "runtime/model-v1")
        selected = [path for path in selected if path.exists()]
    elif not RUNTIME_ROOT.exists():
        return None
    else:
        if RUNTIME_ROOT.is_symlink() or not RUNTIME_ROOT.is_dir():
            raise RuntimeError("AI_RUNTIME_DIRECTORY_INVALID")
        selected = sorted(path for path in RUNTIME_ROOT.iterdir()
                          if path.name.lower().startswith(("ueba-", "postlogin-", "auth-pilot-")))
    for root in selected:
        for path in (root, *root.rglob("*")) if root.is_dir() else (root,):
            if path.is_symlink() or not (path.is_file() or path.is_dir()):
                raise RuntimeError("AI_RUNTIME_ARCHIVE_CONTAINS_UNSAFE_ENTRY")
            if any(token in path.name.lower() for token in ("credential", "password", "secret", "token")):
                raise RuntimeError("AI_RUNTIME_ARCHIVE_CONTAINS_SECRET_NAMED_ENTRY")
            if path.suffix.lower() in (".key", ".pem", ".p12", ".pfx"):
                raise RuntimeError("AI_RUNTIME_ARCHIVE_CONTAINS_PRIVATE_KEY")
    if not selected:
        return None
    file_name = base_name + ".runtime.tar.gz"
    partial = ARCHIVE_ROOT / (file_name + ".partial")
    final = ARCHIVE_ROOT / file_name
    if any(path.exists() or path.is_symlink() for path in (partial, final)):
        raise RuntimeError("RUNTIME_ARCHIVE_ALREADY_EXISTS")
    with tarfile.open(partial, "w:gz") as archive:
        for path in selected:
            archive.add(path, arcname=str(path.relative_to(archive_base)), recursive=True)
    os.chmod(partial, 0o600)
    with tarfile.open(partial, "r:gz") as archive:
        if any(member.issym() or member.islnk() or member.isdev() for member in archive.getmembers()):
            partial.unlink(missing_ok=True)
            raise RuntimeError("AI_RUNTIME_ARCHIVE_CONTAINS_UNSAFE_ENTRY")
    partial.rename(final)
    return {"file_name": file_name, "sha256": sha256_file(final), "bytes": final.stat().st_size,
            "paths": [str(path.relative_to(archive_base)) for path in selected]}


def mysql_query(sql):
    shell = (
        'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" exec mysql --local-infile=0 '
        '--default-character-set=utf8mb4 --batch --raw --skip-column-names '
        '-uroot "$MYSQL_DATABASE" -e ' + sh_quote(sql)
    )
    result = run(compose("exec", "-T", "db", "sh", "-ceu", shell))
    return result.stdout.decode("utf-8", "strict").strip()


def sh_quote(value):
    return "'" + value.replace("'", "'\\''") + "'"


def escaped_ids(ids):
    if any(not ID_RE.fullmatch(value) for value in ids):
        raise RuntimeError("UNEXPECTED_INCIDENT_ID_FORMAT")
    return ",".join("'" + value + "'" for value in ids) or "'__no_ai_incidents__'"


def row_counts():
    ai_where = "i.origin='UEBA' OR i.detector_model_version IS NOT NULL OR i.incident_nature='ACCOUNT_BEHAVIOR_ANOMALY' OR EXISTS (SELECT 1 FROM siem_postlogin_decisions d WHERE d.incident_id=i.id)"
    values = {"ai_incident_count": int(mysql_query(f"SELECT COUNT(*) FROM siem_incidents i WHERE {ai_where}"))}
    for table in AI_TABLES:
        values[table] = int(mysql_query(f"SELECT COUNT(*) FROM `{table}`"))
    return values, ai_where


def incident_ids(ai_where):
    raw = mysql_query("SELECT i.id FROM siem_incidents i WHERE " + ai_where + " ORDER BY i.id")
    ids = [] if not raw else raw.splitlines()
    if any(not ID_RE.fullmatch(value) for value in ids):
        raise RuntimeError("UNEXPECTED_INCIDENT_ID_FORMAT")
    return ids


def dump_command(table, where=None):
    args = ["mysqldump", "--single-transaction", "--quick", "--no-tablespaces",
            "--no-create-info", "--skip-triggers", "--skip-add-locks", "--skip-disable-keys",
            "--skip-comments", "--complete-insert", "--hex-blob", "--set-gtid-purged=OFF"]
    if where is not None:
        args.append("--where=" + where)
    command = ("MYSQL_PWD=\"$MYSQL_ROOT_PASSWORD\" exec "
               + " ".join(sh_quote(arg) for arg in args)
               + ' "$MYSQL_DATABASE" ' + sh_quote(table))
    return compose("exec", "-T", "db", "sh", "-ceu", command)


def stream_dump(command, output):
    try:
        process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        assert process.stdout is not None and process.stderr is not None
        shutil.copyfileobj(process.stdout, output, length=1024 * 1024)
        process.stdout.close()
        error = process.stderr.read(65536)
        process.stderr.close()
        code = process.wait(timeout=1800)
    except (OSError, subprocess.SubprocessError):
        raise RuntimeError("PRIVATE_EXPORT_COMMAND_FAILED") from None
    if code:
        _ = error
        raise RuntimeError("PRIVATE_EXPORT_COMMAND_FAILED")


def create_receipt(receipt_id, archive_sha, file_name, counts, archived_at):
    ddl = """CREATE TABLE IF NOT EXISTS siem_ai_archive_receipts (
      id CHAR(36) NOT NULL PRIMARY KEY,
      archive_sha256 CHAR(64) NOT NULL,
      archive_file_name VARCHAR(180) NOT NULL,
      source_schema_version INT NOT NULL,
      table_counts_json JSON NOT NULL,
      archived_at DATETIME(6) NOT NULL,
      consumed_at DATETIME(6) NULL,
      INDEX idx_ai_archive_receipt_gate (source_schema_version, consumed_at, archived_at),
      CONSTRAINT ck_ai_archive_source_schema CHECK (source_schema_version = 42),
      CONSTRAINT ck_ai_archive_sha_length CHECK (CHAR_LENGTH(archive_sha256) = 64)
    ) ENGINE=InnoDB"""
    mysql_query(ddl)
    counts_json = json.dumps(counts, sort_keys=True, separators=(",", ":"))
    sql = ("INSERT INTO siem_ai_archive_receipts "
           "(id,archive_sha256,archive_file_name,source_schema_version,table_counts_json,archived_at) VALUES ("
           f"'{receipt_id}','{archive_sha}','{file_name}',42,CAST('{counts_json}' AS JSON),'{archived_at}')")
    mysql_query(sql)


def main():
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--environment", choices=("aws", "local", "server"), default="aws")
    args = parser.parse_args()
    global ENVIRONMENT
    ENVIRONMENT = args.environment
    os.umask(0o077)
    ensure_private_directory()
    ensure_writers_stopped()

    counts, predicate = row_counts()
    ids = incident_ids(predicate)
    in_list = escaped_ids(ids)
    incident_count_snapshot = counts["ai_incident_count"]
    if len(ids) != incident_count_snapshot:
        raise RuntimeError("AI_INCIDENT_SNAPSHOT_COUNT_MISMATCH")

    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    archive_id = uuid.uuid4().hex[:12]
    base_name = f"ai-archive-{timestamp}-{archive_id}"
    file_name = base_name + ".sql.gz"
    if not FILE_RE.fullmatch(file_name):
        raise RuntimeError("ARCHIVE_NAME_INVALID")
    final_path = ARCHIVE_ROOT / file_name
    partial_path = ARCHIVE_ROOT / (file_name + ".partial")
    manifest_path = ARCHIVE_ROOT / (base_name + ".manifest.json")
    if any(path.exists() or path.is_symlink() for path in (final_path, partial_path, manifest_path)):
        raise RuntimeError("ARCHIVE_OUTPUT_ALREADY_EXISTS")

    try:
        with partial_path.open("xb") as raw, gzip.GzipFile(fileobj=raw, mode="wb", compresslevel=6, mtime=0) as compressed:
            header = {
                "format": "FLARE_AI_ARCHIVE_SQL_V1",
                "source_schema_version": 42,
                "ai_incident_count": incident_count_snapshot,
                "ai_incident_ids_sha256": hashlib.sha256("\n".join(ids).encode()).hexdigest(),
                "row_counts": counts,
            }
            compressed.write(("-- Private Flare AI archive manifest\n-- "
                              + json.dumps(header, sort_keys=True, separators=(",", ":"))
                              + "\n").encode())
            for table in AI_TABLES:
                stream_dump(dump_command(table), compressed)
            if ids:
                for table, key in INCIDENT_TABLES:
                    where = (f"`finding_id` IN (SELECT `id` FROM `siem_auth_findings` "
                             f"WHERE `incident_id` IN ({in_list}))") if table == "siem_auth_finding_events" \
                            else f"`{key}` IN ({in_list})"
                    stream_dump(dump_command(table, where), compressed)
            compressed.flush()
            raw.flush()
            os.fsync(raw.fileno())
        os.chmod(partial_path, 0o600)
        with gzip.open(partial_path, "rb") as check:
            while check.read(1024 * 1024):
                pass
        archive_sha = sha256_file(partial_path)
        partial_path.rename(final_path)
        model_archive = export_model_volume(base_name)
        runtime_archive = export_runtime_data(base_name)
        archived_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")
        receipt_id = str(uuid.uuid4())
        receipt_counts = {
            **counts,
            "ai_incident_ids_sha256": hashlib.sha256("\n".join(ids).encode()).hexdigest(),
            "database_archive_sha256": archive_sha,
            "model_volume_archive_sha256": None if model_archive is None else model_archive["sha256"],
            "runtime_archive_sha256": None if runtime_archive is None else runtime_archive["sha256"],
        }
        manifest_core = {
            **header,
            "archive_file_name": file_name,
            "database_archive_sha256": archive_sha,
            "model_volume_archive": model_archive,
            "runtime_archive": runtime_archive,
            "row_counts_and_artifact_hashes": receipt_counts,
            "receipt_id": receipt_id,
            "archived_at_utc": archived_at,
            "exported_tables": list(AI_TABLES) + ([name for name, _ in INCIDENT_TABLES] if ids else []),
        }
        archive_sha = hashlib.sha256(json.dumps(manifest_core, sort_keys=True,
                                                separators=(",", ":")).encode()).hexdigest()
        manifest = {**manifest_core, "archive_sha256": archive_sha}
        with manifest_path.open("x", encoding="utf-8") as output:
            json.dump(manifest, output, sort_keys=True, indent=2)
            output.write("\n")
            output.flush()
            os.fsync(output.fileno())
        os.chmod(manifest_path, 0o600)
        create_receipt(receipt_id, archive_sha, base_name + ".manifest.json", receipt_counts, archived_at)
    except Exception:
        partial_path.unlink(missing_ok=True)
        raise

    print(json.dumps({
        "status": "AI_ARCHIVE_READY",
        "receipt_id": receipt_id,
        "archive_manifest": manifest_path.name,
        "archive_sha256": archive_sha,
        "ai_incident_count": incident_count_snapshot,
        "ai_table_row_counts": {table: counts[table] for table in AI_TABLES},
        "private": True,
    }, sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except RuntimeError as failure:
        raise SystemExit(str(failure)) from None
    except Exception:
        raise SystemExit("AI archive failed; private SQL and credential output omitted") from None
