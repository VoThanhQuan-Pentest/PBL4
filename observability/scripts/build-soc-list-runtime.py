#!/usr/bin/env python3
"""Package only the list/UI backend classes against the installed application's libraries."""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[2]
PACKAGE = Path('backend/src/main/java/com/flarefitness/backend')
EXISTING = ['controller/PreventionController.java', 'service/siem/SiemIncidentService.java',
            'service/siem/SiemPreventionService.java']
ADDED = ['controller/SiemWorkspaceReadController.java', 'service/siem/HistoricalRange.java',
         'service/siem/IncidentConsolidation.java', 'service/siem/SiemConsolidatedQueueService.java',
         'service/siem/SiemWorkspaceReadService.java']


def run(args, **kwargs):
    return subprocess.run(args, check=True, capture_output=True, **kwargs)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--base-jar', type=Path, required=True)
    parser.add_argument('--source-base', required=True)
    parser.add_argument('--change-base', required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--source-file', action='append', default=[],
                        help='Explicit package-relative Java source to overlay from the working tree; repeatable')
    args = parser.parse_args()
    base_jar = args.base_jar.resolve()
    output = args.output.resolve()
    if output == base_jar:
        raise ValueError('Output must be a separate artifact')
    selected = args.source_file or EXISTING + ADDED
    for name in selected:
        source = (ROOT / PACKAGE / name).resolve()
        if not source.is_relative_to((ROOT / PACKAGE).resolve()) or source.suffix != '.java' or not source.is_file():
            raise ValueError('Source must be an existing Java file under the backend package')
    original = zipfile.ZipFile(base_jar)
    pom = original.read('META-INF/maven/com.flarefitness/backend/pom.xml')
    source_pom = run(['git', 'show', args.source_base + ':backend/pom.xml'], cwd=ROOT).stdout
    if source_pom != pom:
        raise ValueError('Source baseline does not match the installed Maven manifest')
    patch = run(['git', 'diff', args.change_base, '--', *[str(PACKAGE / n) for n in EXISTING]], cwd=ROOT).stdout
    with tempfile.TemporaryDirectory(prefix='soc-list-build-') as temporary:
        work = Path(temporary)
        for item in original.infolist():
            if item.is_dir() or not item.filename.startswith(('BOOT-INF/classes/', 'BOOT-INF/lib/')):
                continue
            target = work / item.filename
            if not target.resolve().is_relative_to(work):
                raise ValueError('Unexpected archive path')
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(original.read(item))
        src = work / 'src'
        for name in ([] if args.source_file else EXISTING):
            relative = PACKAGE / name
            target = src / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(run(['git', 'show', args.source_base + ':' + str(relative)], cwd=ROOT).stdout)
        if patch and not args.source_file:
            run(['git', 'apply', '--check', '-'], cwd=src, input=patch)
            run(['git', 'apply', '-'], cwd=src, input=patch)
        sources = ([ROOT / PACKAGE / n for n in selected] if args.source_file else
                   [src / PACKAGE / n for n in EXISTING] + [ROOT / PACKAGE / n for n in ADDED])
        classes = work / 'patch-classes'
        classes.mkdir()
        classpath = str(work / 'BOOT-INF/classes') + ':' + str(work / 'BOOT-INF/lib') + '/*'
        run(['javac', '--release', '21', '-parameters', '-cp', classpath, '-d', str(classes), *map(str, sources)])
        overlay = {'BOOT-INF/classes/' + str(p.relative_to(classes)): p.read_bytes()
                   for p in classes.rglob('*.class')}
        resource = ROOT / 'backend/src/main/resources/soc-rules-catalog.json'
        if not args.source_file:
            overlay['BOOT-INF/classes/soc-rules-catalog.json'] = resource.read_bytes()
        output.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(output, 'w') as assembled:
            for item in original.infolist():
                assembled.writestr(copy.copy(item), overlay.pop(item.filename, original.read(item)))
            for name, data in overlay.items():
                assembled.writestr(name, data, compress_type=zipfile.ZIP_DEFLATED)
    with zipfile.ZipFile(output) as candidate:
        changed = [n for n in original.namelist() if not n.endswith('/') and original.read(n) != candidate.read(n)]
        added = sorted(set(candidate.namelist()) - set(original.namelist()))
        if any(n.startswith('BOOT-INF/lib/') or '/db/migration/' in n for n in changed + added):
            raise ValueError('Unexpected dependency or schema change')
        allowed = [str(PACKAGE / n).replace('backend/src/main/java/', 'BOOT-INF/classes/').removesuffix('.java') for n in selected]
        for name in changed + added:
            if name == 'BOOT-INF/classes/soc-rules-catalog.json':
                continue
            if not any(name == prefix + '.class' or name.startswith(prefix + '$') for prefix in allowed):
                raise ValueError('Unexpected class changed: ' + name)
    receipt = {'base_jar_sha256': digest(base_jar.read_bytes()), 'artifact_sha256': digest(output.read_bytes()),
               'source_base': args.source_base, 'change_base': args.change_base,
               'source_sha256': {n: digest((ROOT / PACKAGE / n).read_bytes()) for n in selected},
               'changed_entries': changed, 'added_entries': added,
               'dependencies_unchanged': True, 'database_migrations_unchanged': True,
               'unrelated_classes_unchanged': True}
    output.with_suffix('.receipt.json').write_text(json.dumps(receipt, indent=2) + '\n')
    original.close()
    print(json.dumps({'artifact': str(output), 'changed_entries': len(changed), 'added_entries': len(added),
                      'dependencies_unchanged': True, 'database_migrations_unchanged': True}))


if __name__ == '__main__':
    main()
