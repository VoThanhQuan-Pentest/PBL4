#!/usr/bin/env python3
"""Retire only archived AI runtime assets after the existing-server V43 cutover."""
from pathlib import Path
import hashlib
import json
import os
import shutil
import subprocess

RELEASE = Path('/srv/flare/deploy/releases/soc-v43-20261113')
ARCHIVES = Path('/srv/flare/repo/observability/runtime/private-backups/ai-archives')


def main():
    assert os.geteuid() == 0
    os.umask(0o077)
    assert json.loads((RELEASE / 'acceptance.json').read_text())['passed'] is True
    prepared = json.loads((RELEASE / 'prepared.json').read_text())
    manifest = json.loads((ARCHIVES / prepared['archive']['archive_manifest']).read_text())
    checksum = manifest.pop('archive_sha256')
    assert checksum == prepared['archive']['archive_sha256']
    assert checksum == hashlib.sha256(json.dumps(manifest, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    for name, digest in ((manifest['archive_file_name'], manifest['database_archive_sha256']),
                         (manifest['runtime_archive']['file_name'], manifest['runtime_archive']['sha256'])):
        assert Path(name).name == name
        assert hashlib.sha256((ARCHIVES / name).read_bytes()).hexdigest() == digest
    receipt = prepared['archive']['receipt_id']
    assert all(char in '0123456789abcdef-' for char in receipt)
    query = "SELECT COUNT(*) FROM siem_ai_archive_receipts WHERE id='" + receipt + "' AND consumed_at IS NOT NULL"
    command = ['docker', 'exec', '-i', 'flare-server-db-1', 'sh', '-ceu',
               'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" exec mysql -Ns -uroot "$MYSQL_DATABASE"']
    assert subprocess.check_output(command, input=query.encode()).decode().strip() == '1'
    for container, project, service in (
            ('flare-server-postlogin-worker-1', 'flare-server', 'postlogin-worker'),
            ('flare-ueba-worker-1', 'flare', 'ueba-worker')):
        state = json.loads(subprocess.check_output(['docker', 'inspect', container]))[0]
        assert not state['State']['Running']
        labels = state['Config']['Labels']
        assert labels['com.docker.compose.project'] == project
        assert labels['com.docker.compose.service'] == service
        subprocess.run(['docker', 'rm', container], check=True, stdout=subprocess.DEVNULL)
    for name in manifest['runtime_archive']['paths']:
        assert name in ('runtime-portable', 'runtime/model-v1') or name.startswith('runtime/auth-shadow-')
        path = Path('/srv/flare/deploy') / name
        assert not path.is_symlink() and '..' not in Path(name).parts
        if path.is_dir():
            shutil.rmtree(path)
        elif path.exists():
            path.unlink()
    token = Path('/srv/flare/repo/.secrets/ueba/worker.token')
    assert not token.is_symlink()
    token.unlink(missing_ok=True)
    ids = subprocess.check_output(['docker', 'ps', '-aq', '--filter',
                                   'label=com.docker.compose.project=flare']).decode().split()
    for container in ids:
        state = json.loads(subprocess.check_output(['docker', 'inspect', container]))[0]
        assert not state['State']['Running']
        subprocess.run(['docker', 'update', '--restart=no', container], check=True, stdout=subprocess.DEVNULL)
    result = {'archive_verified': True, 'receipt_consumed': True, 'active_ai_workers_removed': True,
              'active_model_paths_removed': True, 'legacy_runtime_autostart_disabled': True,
              'persistent_service_volumes_deleted': False}
    with (RELEASE / 'cleanup.json').open('x') as output:
        json.dump(result, output, indent=2)
    print(json.dumps(result))


if __name__ == '__main__':
    main()
