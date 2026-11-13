#!/usr/bin/env python3
"""Gated V43 cutover for the existing /srv/flare flare-server deployment.

Run as root on Web only, after loading the verified candidate images. Private
resolved configuration and full backups never leave the target host.
"""
import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import subprocess
from datetime import datetime, timezone

ROOT = Path('/srv/flare/repo')
DEPLOY = Path('/srv/flare/deploy')
RELEASE = DEPLOY / 'releases/soc-v43-20261113'
WRAPPER = DEPLOY / 'flare-compose'
APP_IMAGE = 'flare/siem-app:soc-v43-20261113'
NGINX_IMAGE = 'flare/siem-nginx:soc-v43-20261113'
EXPECTED = {APP_IMAGE: 'sha256:0d3080e0b314782bf8e2e3c3fb63cc9ae4c4f70cd8a18e1dd07148ef22489149',
            NGINX_IMAGE: 'sha256:a58f9075643405de2def76e3d4679083ed6adcff0b2b4300d3989c120f578c47'}
CONTENT = {APP_IMAGE: 'c4d7096e3002df75e232738b5b71cf71813ea40683ae594e1eebbdcbbff6d898',
           NGINX_IMAGE: '66aca26f3819b23492f9c680d42c3b369adc039bb4936cea6ae74bd3b2f55881'}


def run(args, data=None):
    result = subprocess.run(args, input=data, capture_output=True, timeout=1800)
    if result.returncode:
        if RELEASE.is_dir():
            failure = RELEASE / 'last-command-failure.log'
            failure.write_bytes(result.stdout + b'\n' + result.stderr)
            failure.chmod(0o600)
        raise RuntimeError('COMMAND_FAILED:' + Path(args[0]).name)
    return result.stdout


def sql(statement):
    return run(['docker', 'exec', '-i', 'flare-server-db-1', 'sh', '-ceu',
                'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" exec mysql --local-infile=0 -Ns -uroot "$MYSQL_DATABASE"'],
               statement.encode()).decode().strip()


def write_private(path, value):
    with path.open('x') as out:
        json.dump(value, out, indent=2)
        out.write('\n')
    path.chmod(0o600)


def compose(*args):
    return ['docker', 'compose', '--project-name', 'flare-server', '--profile', 'observability',
            '-f', str(RELEASE / 'compose.json'), *args]


def configure_gateway_transport(current):
    gateway = current['services']['gateway']
    if gateway.get('environment', {}).get('PREVENTION_TLS_CERT_FILE'):
        hostname = gateway['environment']['PREVENTION_MANAGEMENT_UPSTREAM_HOST']
        if hostname != 'app.flarefitness.site':
            raise RuntimeError('UNEXPECTED_GATEWAY_TLS_HOSTNAME')
        address = gateway['networks']['flare-internal']['ipv4_address']
        current['services']['app']['environment']['SIEM_PREVENTION_GATEWAY_URL'] = 'https://' + hostname + ':8082'
        current['services']['app'].setdefault('extra_hosts', {})[hostname] = address


def prepare():
    if (RELEASE / 'prepared.json').exists():
        raise RuntimeError('ALREADY_PREPARED_INSPECT_CHECKPOINT')
    if sql('SELECT version FROM flyway_schema_history WHERE success=1 ORDER BY installed_rank DESC LIMIT 1') != '42':
        raise RuntimeError('SCHEMA_42_REQUIRED')
    imported_ids = {}
    for image in EXPECTED:
        metadata = json.loads(run(['docker', 'image', 'inspect', image]))[0]
        # Docker versions differ in whether absent optional Config fields are
        # emitted as null; layers and every populated runtime field must match.
        config = {key: value for key, value in metadata['Config'].items() if value is not None}
        content = hashlib.sha256(json.dumps({'rootfs': metadata['RootFS'], 'config': config},
                                           sort_keys=True, separators=(',', ':')).encode()).hexdigest()
        if content != CONTENT[image]:
            raise RuntimeError('CANDIDATE_IMAGE_CONTENT_MISMATCH')
        imported_ids[image] = metadata['Id']
    original = json.loads(run([str(WRAPPER), 'config', '--format', 'json']))
    if original.get('name') != 'flare-server':
        raise RuntimeError('COMPOSE_PROJECT_MISMATCH')
    write_private(RELEASE / 'previous-compose.json', original)
    (RELEASE / 'previous-wrapper.sh').write_bytes(WRAPPER.read_bytes())
    (RELEASE / 'previous-wrapper.sh').chmod(0o600)
    run([str(WRAPPER), 'stop', 'gateway', 'nginx', 'app', 'postlogin-worker'])
    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    backup = RELEASE / ('mysql-schema42-' + stamp + '.sql.gz')
    with backup.open('xb') as raw, gzip.GzipFile(fileobj=raw, mode='wb', mtime=0) as out:
        p = subprocess.Popen(['docker', 'exec', 'flare-server-db-1', 'sh', '-ceu',
            'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" exec mysqldump --single-transaction --quick --no-tablespaces '
            '--routines --triggers --events --set-gtid-purged=OFF -uroot "$MYSQL_DATABASE"'],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        import shutil
        shutil.copyfileobj(p.stdout, out)
        p.stdout.close()
        if p.wait(timeout=300):
            raise RuntimeError('FULL_BACKUP_FAILED')
    digest = hashlib.sha256(backup.read_bytes()).hexdigest()
    restore = RELEASE / 'restore-check.json'
    run(['python3', str(ROOT / 'observability/scripts/verify-aws-backup-restore.py'),
         '--backup', str(backup), '--expected-backup-sha256', digest, '--output', str(restore)])
    archive = json.loads(run(['python3', str(ROOT / 'observability/scripts/archive-ai-data.py'),
                              '--environment', 'server']))
    if archive.get('status') != 'AI_ARCHIVE_READY':
        raise RuntimeError('AI_ARCHIVE_NOT_READY')
    current = json.loads(json.dumps(original))
    for name in list(current['services']):
        if 'ueba' in name.lower() or 'postlogin' in name.lower():
            del current['services'][name]
    for service in current['services'].values():
        service.pop('build', None)
        depends = service.get('depends_on', {})
        for name in list(depends):
            if name not in current['services']:
                del depends[name]
    app = current['services']['app']
    app['image'] = imported_ids[APP_IMAGE]
    app['environment'] = {key: value for key, value in app['environment'].items()
                          if not any(token in key for token in ('UEBA', 'POSTLOGIN', 'AUTH_SHADOW'))}
    app['environment']['SIEM_ELASTICSEARCH_ALERT_INDEX'] = '.alerts-security.alerts-default'
    app['volumes'] = [mount for mount in app.get('volumes', [])
                      if mount.get('target') not in ('/run/ueba-postlogin', '/run/secrets/ueba.token')]
    current['services']['nginx']['image'] = imported_ids[NGINX_IMAGE]
    configure_gateway_transport(current)
    write_private(RELEASE / 'compose.json', current)
    run(compose('config', '--quiet'))
    resolved = json.loads(run(compose('config', '--format', 'json')))
    for name in ('app', 'db', 'redis', 'gateway'):
        if resolved['services'][name].get('environment') != current['services'][name].get('environment'):
            raise RuntimeError('RESOLVED_ENVIRONMENT_CHANGED:' + name)
    write_private(RELEASE / 'prepared.json', {'backup': backup.name, 'backup_sha256': digest,
        'archive': archive, 'source_images': EXPECTED, 'imported_images': imported_ids,
        'image_content_sha256': CONTENT, 'schema': 42, 'prepared_at': stamp})
    print(json.dumps({'prepared': True, 'backup_sha256': digest,
                      'archive_sha256': archive['archive_sha256']}))


def apply():
    if not (RELEASE / 'prepared.json').is_file() or (RELEASE / 'completed.json').exists():
        raise RuntimeError('PREPARED_UNAPPLIED_RELEASE_REQUIRED')
    try:
        run(compose('up', '-d', '--no-deps', '--wait', '--wait-timeout', '240', 'app'))
        run(compose('up', '-d', '--no-deps', '--wait', '--wait-timeout', '180', 'nginx', 'gateway', 'filebeat'))
        if sql('SELECT version FROM flyway_schema_history WHERE success=1 ORDER BY installed_rank DESC LIMIT 1') != '43':
            raise RuntimeError('SCHEMA_43_REQUIRED')
        remaining = sql("SELECT COUNT(*) FROM information_schema.tables WHERE table_schema=DATABASE() AND "
                        "(table_name LIKE 'siem_ueba_%' OR table_name LIKE 'siem_postlogin_%' "
                        "OR table_name IN ('siem_account_behavior_windows','siem_shadow_assessments'))")
        if remaining != '0':
            raise RuntimeError('AI_TABLES_REMAIN')
        run(['curl', '--fail', '--silent', '--show-error', '--max-time', '20',
             '--resolve', 'app.flarefitness.site:443:127.0.0.1', 'https://app.flarefitness.site/api/health'])
        run(['docker', 'update', '--restart=no', 'flare-server-postlogin-worker-1'])
        WRAPPER.write_text('#!/bin/bash\nset -euo pipefail\nexec sudo docker compose --project-name flare-server '
                           '--profile observability -f ' + str(RELEASE / 'compose.json') + ' "$@"\n')
        WRAPPER.chmod(0o755)
        write_private(RELEASE / 'completed.json', {'passed': True, 'schema': 43, 'images': EXPECTED,
            'completed_at': datetime.now(timezone.utc).isoformat()})
        print(json.dumps({'deployed': True, 'schema': 43, 'https_health': True}))
    except Exception:
        subprocess.run(compose('stop', 'app'), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('prepare', 'apply'))
    args = parser.parse_args()
    if os.geteuid() != 0 or not ROOT.is_dir() or not WRAPPER.is_file():
        raise RuntimeError('ROOT_ON_EXISTING_WEB_REQUIRED')
    os.umask(0o077)
    RELEASE.mkdir(parents=True, exist_ok=True, mode=0o700)
    {'prepare': prepare, 'apply': apply}[args.action]()


if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        raise SystemExit('V43 cutover stopped: ' + type(error).__name__ +
                         '. Inspect private checkpoint; app stays stopped after apply failure.') from None
