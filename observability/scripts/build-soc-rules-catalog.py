#!/usr/bin/env python3
"""Refresh declared build fingerprints. Does not contact or configure running services."""
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CATALOG = ROOT / 'backend/src/main/resources/soc-rules-catalog.json'

def main():
    catalog = json.loads(CATALOG.read_text())
    for entry in catalog['entries']:
        source = (ROOT / entry['source']).resolve()
        if not source.is_relative_to(ROOT):
            raise ValueError('Catalog source outside repository')
        entry['source_sha256'] = hashlib.sha256(source.read_bytes()).hexdigest()
    CATALOG.write_text(json.dumps(catalog, ensure_ascii=False, indent=2) + '\n')

if __name__ == '__main__':
    main()
