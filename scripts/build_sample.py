#!/usr/bin/env python3
"""
Builds sample/data.json.gz from real scan results (for maintainers).

    build_sample.py web-shop=RESULT_DIR[,OLDER_RESULT_DIR] [name=...] [name:pr=RESULT_DIR]

RESULT_DIR is a folder in logs/tool-output of a scan of a test repository.
Findings that only the older result has are shown as fixed in the meantime.
Never use a real repository: the file is part of the project.
"""

import gzip
import json
import os
import sys
import zlib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DAYS = (27, 20, 12, 4, 0)  # when the scans of each repository took place
KEEP = ('file', 'line', 'type', 'title', 'message', 'severity', 'category', 'cwe', 'sources', 'snippet', 'details', 'fingerprint', 'new')
# What the pretend team does. Everything else is still open.
WORK = [
    {'repository': 'web-shop', 'package': 'express', 'state': 'in_progress', 'comment': 'Planned for the next release.'},
    {'repository': 'web-shop', 'package': 'ansi-html', 'state': 'accepted', 'comment': 'Only runs on the computers of developers, never on a server.'},
]
EARLY = ('express', 'PyYAML', 'lodash')  # known for longer, so some of them are overdue


def read(directory, name='merged.json'):
    with open(os.path.join(directory, name), encoding='utf-8') as f:
        return json.load(f)


def package(finding):
    return next((d['package'] for d in finding['details'].values() if d.get('package')), None)


def first_day(finding):
    name = package(finding)
    if name in EARLY:
        return 20
    key = zlib.crc32((name or finding['title']).encode())
    return 4 if finding['severity'] == 'CRITICAL' else (27, 20, 12, 4)[key % 4]


def slim(finding, days, **extra):
    return {**{k: finding[k] for k in KEEP if k in finding}, 'message': finding['message'][:1200], 'days': days, **extra}


def main():
    repositories = {}
    for argument in sys.argv[1:]:
        name, _, places = argument.partition('=')
        name, _, kind = name.partition(':')
        new, *older = places.split(',')
        findings = [f for f in read(new)['findings'] if f['file'].isprintable() and '<' not in f['file']]
        if kind == 'pr':
            repository = repositories[name]
            repository['scans'].append({'days': 2, 'pr': {'number': 12, 'title': 'Add export', 'branch': 'main'}})
            repository['findings'] += [slim(f, [2, 2], pr_only=True) for f in findings if f.get('new')]
            continue
        current = {f['fingerprint'] for f in findings}
        gone = [f for f in read(older[0])['findings'] if f['fingerprint'] not in current and package(f)] if older else []
        repositories[name] = {
            'name': name, 'scans': [{'days': d} for d in DAYS], 'inventory': read(new, 'sbom.json'),
            'findings': [slim(f, [first_day(f), None]) for f in findings]
            + [slim(f, [27, 12 if zlib.crc32(package(f).encode()) % 2 else 4]) for f in gone]}
    text = json.dumps({'repositories': list(repositories.values()), 'work': WORK}, separators=(',', ':'), sort_keys=True)
    text = text.replace('northwind', 'sample').replace('Northwind', 'Sample')
    os.makedirs(os.path.join(ROOT, 'sample'), exist_ok=True)
    with open(os.path.join(ROOT, 'sample', 'data.json.gz'), 'wb') as raw, gzip.GzipFile('', 'wb', 9, raw, 0) as f:
        f.write(text.encode())
    print({r['name']: len(r['findings']) for r in repositories.values()}, os.path.getsize(raw.name) // 1024, 'KiB')


if __name__ == '__main__':
    main()
