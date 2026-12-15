#!/usr/bin/env python3
"""Stage the portable Windows x64 runner using the frontend's existing lockfile."""

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from urllib.request import urlopen
from zipfile import ZipFile

HERE = Path(__file__).resolve().parent
FRONTEND = HERE.parents[1]
ROOT = FRONTEND.parent
NODE = '24.18.0'
MODULES = ('playwright', 'playwright-core')
SOURCES = ('traffic-cli.mjs', 'traffic-catalog.mjs', 'traffic-browser.mjs',
           'traffic-workflows.mjs', 'protocol.mjs')
RULES = ROOT / 'backend/src/main/resources/soc/demo-rules.ndjson'


def checksum(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def download(url, path):
    with urlopen(url, timeout=45) as source, path.open('wb') as target:
        if not source.url.startswith('https://nodejs.org/'):
            raise RuntimeError('Unexpected Node runtime download origin')
        shutil.copyfileobj(source, target)


def package(output):
    if output.suffix != '.zip' or output.exists():
        raise ValueError('Specify a new .zip output path')
    if shutil.disk_usage(output.parent).free < 2 * 1024**3:
        raise RuntimeError('2 GiB of staging disk space required')
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    lock = json.loads((FRONTEND / 'package-lock.json').read_text(encoding='utf-8'))
    env = os.environ.copy()
    for key in ('NODE_OPTIONS', 'NODE_PATH', 'NODE_TLS_REJECT_UNAUTHORIZED',
                'PLAYWRIGHT_DOWNLOAD_HOST', 'PLAYWRIGHT_CHROMIUM_DOWNLOAD_HOST',
                'PLAYWRIGHT_FFMPEG_DOWNLOAD_HOST', 'PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD'):
        env.pop(key, None)
    env['PLAYWRIGHT_HOST_PLATFORM_OVERRIDE'] = 'win64'
    npm = shutil.which('npm.cmd' if os.name == 'nt' else 'npm')
    if not npm:
        raise RuntimeError('npm is required on the build host')
    with tempfile.TemporaryDirectory(prefix='flare-win-', dir=output.parent) as temporary:
        work = Path(temporary)
        stage = work / 'stage'
        app = stage / 'app'
        app.mkdir(parents=True)
        env['PLAYWRIGHT_BROWSERS_PATH'] = str(stage / 'browsers')
        for name in ('package.json', 'package-lock.json'):
            shutil.copyfile(FRONTEND / name, work / name)
        subprocess.run([npm, 'ci', '--ignore-scripts', '--no-audit', '--no-fund'],
                       cwd=work, env=env, check=True)
        audit = subprocess.run([npm, 'audit', '--json'], cwd=work, env=env,
                               stdout=subprocess.PIPE, text=True, check=False)
        report = json.loads(audit.stdout)
        if 'error' in report or 'vulnerabilities' not in report:
            raise RuntimeError('npm audit results unavailable')
        if set(report['vulnerabilities']) & set(MODULES):
            raise RuntimeError('npm audit flagged a Windows runtime module')
        for name in MODULES:
            shutil.copytree(work / 'node_modules' / name, stage / 'node_modules' / name)
        (stage / 'node_modules/package.json').write_text('{}\n', encoding='utf-8')
        subprocess.run(['node', str(stage / 'node_modules/playwright/cli.js'),
                        'install', 'chromium', '--no-shell'], cwd=stage, env=env, check=True)
        shutil.rmtree(stage / 'browsers/.links', ignore_errors=True)
        if not list((stage / 'browsers').glob('chromium-*/chrome-win64/chrome.exe')):
            raise RuntimeError('Windows Chromium missing')

        filename = f'node-v{NODE}-win-x64.zip'
        base = f'https://nodejs.org/dist/v{NODE}/'
        download(base + 'SHASUMS256.txt', work / 'node-sums')
        expected = next((line.split()[0] for line in (work / 'node-sums').read_text().splitlines()
                         if line.split()[1:] == [filename]), None)
        download(base + filename, work / filename)
        if not expected or checksum(work / filename) != expected:
            raise RuntimeError('Node distribution checksum mismatch')
        runtime = stage / 'runtime'
        runtime.mkdir()
        with ZipFile(work / filename) as archive:
            for name in ('node.exe', 'LICENSE'):
                (runtime / name).write_bytes(archive.read(f'node-v{NODE}-win-x64/{name}'))

        for name in SOURCES:
            shutil.copyfile(HERE / name, app / name)
        shutil.copyfile(RULES, app / RULES.name)
        shutil.copyfile(HERE / 'start-windows.cmd', stage / 'Start.cmd')
        shutil.copyfile(HERE / 'WINDOWS.md', stage / 'HUONG-DAN.md')
        metadata = {
            'source': commit, 'target': 'Windows 11 x64', 'node': NODE,
            'playwright': lock['packages']['node_modules/playwright']['version'],
            'catalogSha256': checksum(RULES),
            'sourceStatus': 'working-tree',
            'scriptSha256': {name: checksum(app / name) for name in SOURCES},
        }
        (app / 'release.json').write_text(json.dumps(metadata, indent=2) + '\n', encoding='utf-8')
        files = sorted(path for path in stage.rglob('*') if path.is_file())
        sums = stage / 'SHA256SUMS'
        sums.write_text(''.join(f'{checksum(path)}  {path.relative_to(stage).as_posix()}\n'
                               for path in files), encoding='utf-8', newline='\n')
        archive = work / 'result.zip'
        with ZipFile(archive, 'w', compression=8, compresslevel=3) as zipped:
            for path in [*files, sums]:
                zipped.write(path, path.relative_to(stage).as_posix())
        with ZipFile(archive) as zipped:
            if zipped.testzip() is not None:
                raise RuntimeError('ZIP integrity check failed')
        if output.exists():
            raise FileExistsError(output)
        archive.rename(output)
        print(f'{output}\nSHA256 {checksum(output)}')


if __name__ == '__main__':
    if len(sys.argv) != 2:
        raise SystemExit('Usage: python package-windows.py /path/to/new.zip')
    package(Path(sys.argv[1]).resolve())
