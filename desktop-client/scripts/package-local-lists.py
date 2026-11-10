#!/usr/bin/env python3
"""Build the requested desktop changes using an existing local JavaFX runtime."""
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[2]
SOURCES = ['controller/DashboardController.java', 'api/SiemApiClient.java', 'model/SiemModels.java',
           'ui/IncidentPresentation.java', 'ui/HistoryRangePicker.java', 'ui/IncidentJourneyPane.java',
           'ui/RulesAndAiPane.java']
RESOURCES = ['fxml/dashboard.fxml', 'css/siem.css']


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--base-image', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    base = args.base_image.resolve()
    output = args.output.resolve()
    if output.exists():
        raise ValueError('Choose a new output directory')
    original_jar = base / 'lib/app/flare-security-monitor-0.1.0-SNAPSHOT.jar'
    with tempfile.TemporaryDirectory(prefix='soc-desktop-') as temp:
        classes = Path(temp) / 'classes'
        classes.mkdir()
        source = ROOT / 'desktop-client/src/main/java/com/flarefitness/monitor'
        subprocess.run(['javac', '--release', '21', '-cp', str(base / 'lib/app') + '/*',
                        '-d', str(classes), *[str(source / name) for name in SOURCES]], check=True)
        overlay = {str(p.relative_to(classes)): p.read_bytes() for p in classes.rglob('*.class')}
        for name in RESOURCES:
            overlay[name] = (ROOT / 'desktop-client/src/main/resources' / name).read_bytes()
        new_jar = Path(temp) / 'app.jar'
        with zipfile.ZipFile(original_jar) as original, zipfile.ZipFile(new_jar, 'w') as candidate:
            for item in original.infolist():
                candidate.writestr(copy.copy(item), overlay.pop(item.filename, original.read(item)))
            for name, data in overlay.items():
                candidate.writestr(name, data, compress_type=zipfile.ZIP_DEFLATED)
        shutil.copytree(base, output, symlinks=True, copy_function=os.link)
        target = output / 'lib/app' / original_jar.name
        target.unlink()  # Break the new hard link before replacing only the new package's JAR.
        shutil.copy2(new_jar, target)
    libraries = [p for p in (base / 'lib/app').glob('*.jar') if p.name != original_jar.name]
    assert all(sha(p) == sha(output / 'lib/app' / p.name) for p in libraries)
    receipt = {'base_image': str(base), 'artifact': str(output), 'base_jar_sha256': sha(original_jar),
               'app_jar_sha256': sha(target), 'libraries_unchanged': True, 'javafx_runtime_unchanged': True,
               'changed_source_files': SOURCES, 'changed_resources': RESOURCES}
    output.with_suffix('.receipt.json').write_text(json.dumps(receipt, indent=2) + '\n')
    print(json.dumps({'artifact': str(output), 'libraries_unchanged': True, 'javafx_runtime_unchanged': True}))


if __name__ == '__main__':
    main()
