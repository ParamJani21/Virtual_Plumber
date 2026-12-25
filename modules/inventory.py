"""
Package inventory (SBOM): every third-party package of the scanned repositories.

Trivy lists the packages of each dependency scan. The list is stored next to
the scan result; the latest one of every branch makes up the inventory.
"""

import json
import os
import re
import threading
import uuid
from collections import deque

from models.vulnerability import Vulnerability
from modules import paths
from modules.findings import SEVERITIES, count_by_severity, version_key
from modules.history import get_scan_history
from modules.vulnerabilities import ACTIVE, _items
from validators.input_validators import is_valid_scan_id

MAX_PACKAGES = 200_000
MAX_NOTES = 200
PER_PAGE = 100
_FILE = 'sbom.json'
_cache = {}  # scan id -> stored inventory
_lock = threading.Lock()


# -------------------------------------------------------- Reading a scan

def _text(value, limit=300):
    return str(value or '')[:limit]


def packages_from_trivy(report, relative):
    """Packages in a Trivy report. `relative` maps a target to its path in the repository."""
    packages = []
    for target in report.get('Results') or []:
        for p in target.get('Packages') or []:
            relationship = p.get('Relationship') or ''
            if relationship in ('root', 'workspace') or not p.get('Name'):
                continue  # the project itself
            packages.append({
                'id': _text(p.get('ID') or f"{p['Name']}@{p.get('Version') or ''}"),
                'name': _text(p['Name']), 'version': _text(p.get('Version'), 100),
                'ecosystem': _text(target.get('Type') or 'other', 40), 'file': _text(relative(target.get('Target')), 1000),
                'purl': _text((p.get('Identifier') or {}).get('PURL'), 600),
                'licenses': [_text(x, 100) for x in (p.get('Licenses') or [])[:10]],
                'direct': True if relationship == 'direct' else False if relationship == 'indirect' or p.get('Indirect') else None,
                'dev': bool(p.get('Dev')), 'depends_on': [_text(d) for d in p.get('DependsOn') or []],
            })
            if len(packages) >= MAX_PACKAGES:
                return packages
    return packages


# Without its lock file, a project's exact packages are unknown.
_LOCKS = {
    'package.json': ('package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock', 'pnpm-lock.yaml', 'bun.lock'),
    'Pipfile': ('Pipfile.lock',), 'pyproject.toml': ('poetry.lock', 'uv.lock', 'pylock.toml'),
    'Gemfile': ('Gemfile.lock',), 'composer.json': ('composer.lock',), 'Cargo.toml': ('Cargo.lock',),
    'build.gradle': ('gradle.lockfile', 'buildscript-gradle.lockfile'), 'build.gradle.kts': ('gradle.lockfile',),
    'pubspec.yaml': ('pubspec.lock',), 'mix.exs': ('mix.lock',), 'Package.swift': ('Package.resolved',),
    '.csproj': ('packages.lock.json', 'packages.config'),
}
_DECLARES = re.compile(r'dependenc|dependencies|require|deps|gem\s|implementation|\[packages\]|PackageReference', re.I)
_SKIP_DIRS = {'node_modules', 'vendor', '.venv', 'venv', 'bower_components'}


def find_unlisted(root):
    """Files that declare packages whose exact versions no scanner can know."""
    notes, locks = [], {}
    for directory, folders, files in os.walk(root):
        folders[:] = sorted(f for f in folders if f not in _SKIP_DIRS)
        here = locks[directory] = set(files) | locks.get(os.path.dirname(directory), set())
        for name in sorted(files):
            path = os.path.join(directory, name)
            wanted = _LOCKS.get('.csproj' if name.endswith('.csproj') else name)
            requirements = re.fullmatch(r'requirements[\w.-]*\.txt', name)
            if not (wanted or requirements) or os.path.islink(path):
                continue
            with open(path, encoding='utf-8', errors='replace') as f:
                content = f.read(1_000_000)
            reason = None
            if requirements and name != 'requirements.txt':
                reason = 'Only a file named requirements.txt is read'
            elif requirements:
                lines = [x.split('#')[0].strip() for x in content.splitlines()]
                loose = [x for x in lines if x and not x.startswith('-') and '==' not in x]
                reason = f'{len(loose)} of its packages have no exact version (==)' if loose else None
            elif not here.intersection(wanted) and _DECLARES.search(content):
                reason = f'{wanted[0]} is missing'
            if reason:
                notes.append({'file': os.path.relpath(path, root)[:1000], 'reason': reason})
                if len(notes) >= MAX_NOTES:
                    return notes
    return notes


# ------------------------------------------------------------------ Storage

def _path(scan_id):
    return os.path.join(paths.SCANS_DIR, scan_id, _FILE)


def scan_exists(scan_id):
    return is_valid_scan_id(scan_id) and os.path.isfile(os.path.join(paths.SCANS_DIR, scan_id, 'merged.json'))


def save(directory, inventory):
    temporary = os.path.join(directory, f'.{_FILE}.tmp')
    with open(temporary, 'w', encoding='utf-8') as f:
        json.dump(inventory, f)
    os.replace(temporary, os.path.join(directory, _FILE))


def _load(scan_id):
    with _lock:
        if scan_id in _cache:
            return _cache[scan_id]
    try:
        with open(_path(scan_id), encoding='utf-8') as f:
            data = json.load(f)
    except (OSError, ValueError):
        return None
    with _lock:
        _cache[scan_id] = data
    return data


def _current(user):
    """([(scan, inventory)] of each branch, [repositories without one])."""
    latest, repositories, listed = {}, {}, set()
    for scan in get_scan_history(user):  # newest first
        if scan['is_pr_scan'] or scan['scan_status'] != 'completed':
            continue
        repo = scan['repository'].lower()
        repositories.setdefault(repo, scan['repository'])
        if (repo, scan['branch']) not in latest and os.path.isfile(_path(scan['scan_id'])):
            latest[repo, scan['branch']] = scan
            listed.add(repo)
    ordered = sorted(latest.values(), key=lambda s: (s['repository'].lower(), s['branch']))
    found = [(scan, data) for scan in ordered if (data := _load(scan['scan_id']))]
    return found, sorted(name for repo, name in repositories.items() if repo not in listed)


def trim_cache():
    """Forget inventories that are no longer the latest of a branch."""
    keep = {scan['scan_id'] for scan, _ in _current(None)[0]}
    with _lock:
        for scan_id in set(_cache) - keep:
            del _cache[scan_id]


# ------------------------------------------------------------------ Queries

def _vulnerable(user):
    """(repository, branch, file, package, version) -> open vulnerabilities."""
    index = {}
    for item in _items(user, Vulnerability.present.is_(True), Vulnerability.package.isnot(None)):
        if item['status'] in ACTIVE:
            for branch in item['branches']:
                for version in (item['installed'] or '').split(', '):
                    index.setdefault((item['repository'].lower(), branch, item['file'], item['package'], version), []).append(item)
    return index


def _uses(user, repository=''):
    vulnerable = _vulnerable(user)
    for scan, data in _current(user)[0]:
        repo = scan['repository']
        if repository and repo.lower() != repository.lower():
            continue
        for p in data['packages']:
            yield scan, data, p, vulnerable.get((repo.lower(), scan['branch'], p['file'], p['name'], p['version']), [])


def _rows(user, filters):
    rows = {}
    for scan, _, p, problems in _uses(user, filters.get('repository')):
        row = rows.setdefault((p['ecosystem'], p['name']), {
            'ecosystem': p['ecosystem'], 'name': p['name'], 'versions': set(), 'repositories': set(), 'licenses': set(),
            'direct': None, 'dev': True, 'use': 'not_found', 'problems': {}})
        row['versions'].add(p['version'])
        row['repositories'].add(scan['repository'])
        row['licenses'].update(p['licenses'])
        row['dev'] = row['dev'] and p['dev']
        row['use'] = min(row['use'], p.get('use') or 'unknown', key=('used', 'unknown', 'not_found').index)
        if p['direct'] is not None:
            row['direct'] = bool(row['direct'] or p['direct'])
        row['problems'].update({v['id']: v for v in problems})
    output = []
    for row in rows.values():
        problems = list(row.pop('problems').values())
        fixes = [v['fixed'] for v in problems if v['fixed']]
        output.append({**row, 'versions': sorted(row['versions'], key=version_key),
                       'repositories': sorted(row['repositories']), 'licenses': sorted(row['licenses']),
                       'severity': count_by_severity(problems), 'vulnerabilities': len(problems),
                       'update_to': max(fixes, key=version_key) if fixes else None})
    output.sort(key=lambda r: ([-r['severity'][s] for s in SEVERITIES], r['name'].lower(), r['ecosystem']))
    return output


def search(user, filters):
    """(matching rows, all rows of the chosen repository)."""
    rows = _rows(user, filters)
    text, show = (filters.get('q') or '').lower(), filters.get('show')
    matches = {'vulnerable': lambda r: r['vulnerabilities'], 'direct': lambda r: r['direct'], 'dev': lambda r: r['dev'],
               'no-license': lambda r: not r['licenses'],
               'not-used': lambda r: r['use'] == 'not_found' and r['direct'], 'several': lambda r: len(r['versions']) > 1}
    return [r for r in rows
            if text in ' '.join([r['name'], *r['versions'], *r['licenses']]).lower()
            and (not filters.get('ecosystem') or r['ecosystem'] == filters['ecosystem'])
            and matches.get(show, lambda r: True)(r)], rows


def list_packages(user, filters, page=1):
    shown, rows = search(user, filters)
    chosen = (filters.get('repository') or '').lower()
    current, without = _current(user)
    pages = max(1, -(-len(shown) // PER_PAGE))
    page = max(1, min(page, pages))
    return {
        'summary': {'packages': len(rows), 'versions': sum(len(r['versions']) for r in rows),
                    'direct': sum(bool(r['direct']) for r in rows), 'dev': sum(r['dev'] for r in rows),
                    'vulnerable': sum(bool(r['vulnerabilities']) for r in rows)},
        'ecosystems': sorted({r['ecosystem'] for r in rows}),
        'sources': [{'repository': s['repository'], 'branch': s['branch'], 'timestamp': s['timestamp']} for s, _ in current],
        'without_inventory': without,
        'unlisted': [{'repository': s['repository'], 'branch': s['branch'], **note} for s, data in current
                     if not chosen or s['repository'].lower() == chosen for note in data.get('unlisted', [])],
        'packages': shown[(page - 1) * PER_PAGE:page * PER_PAGE], 'total': len(shown), 'page': page, 'pages': pages,
    }


def _chain(packages, target, file):
    """Shortest way from a direct dependency to the package, as name@version."""
    here = [p for p in packages if p['file'] == file]
    known = {p['id']: p for p in here}
    label = lambda i: f"{known[i]['name']} {known[i]['version']}"
    queue = deque([p['id']] for p in here if p['direct'])
    seen = {path[0] for path in queue}
    while queue:
        path = queue.popleft()
        if path[-1] == target:
            return [label(i) for i in path]
        for following in known[path[-1]]['depends_on']:
            if following in known and following not in seen:
                seen.add(following)
                queue.append([*path, following])
    return []


def package_details(user, ecosystem, name):
    uses = [{
        'repository': scan['repository'], 'branch': scan['branch'], 'file': p['file'], 'version': p['version'],
        'direct': p['direct'], 'dev': p['dev'], 'licenses': p['licenses'],
        'use': p.get('use') or 'unknown', 'used_in': p.get('used_in') or '',
        'via': _chain(data['packages'], p['id'], p['file']) if p['direct'] is False else [],
        'vulnerabilities': [{k: v[k] for k in ('id', 'severity', 'title', 'advisory', 'fixed')} for v in problems],
    } for scan, data, p, problems in _uses(user) if (p['ecosystem'], p['name']) == (ecosystem, name)]
    return {'ecosystem': ecosystem, 'name': name, 'uses': uses[:500], 'total': len(uses)} if uses else None


def introduced_by(user, item):
    """Dependency chain of a vulnerable package, if it is an indirect one."""
    versions = (item['installed'] or '').split(', ')
    for scan, data in _current(user)[0]:
        if scan['repository'].lower() != item['repository'].lower() or scan['branch'] not in item['branches']:
            continue
        for p in data['packages']:
            if p['name'] == item['package'] and p['file'] == item['file'] and p['version'] in versions and p['direct'] is False:
                return _chain(data['packages'], p['id'], p['file'])
    return []


# ------------------------------------------------------------------- Export

def cyclonedx(user, repository, branch):
    """CycloneDX 1.5 document of one branch, or None."""
    match = next(((s, d) for s, d in _current(user)[0]
                  if s['repository'].lower() == repository.lower() and s['branch'] == branch), None)
    if match is None:
        return None
    scan, data = match
    ref = lambda p: p['purl'] or f"{p['ecosystem']}:{p['name']}@{p['version']}"
    by_id = {(p['file'], p['id']): ref(p) for p in data['packages']}
    components, edges, direct = {}, {}, set()
    for p in data['packages']:
        component = components.setdefault(ref(p), {
            'type': 'library', 'bom-ref': ref(p), 'name': p['name'], 'version': p['version'],
            'scope': 'optional' if p['dev'] else 'required',
            **({'purl': p['purl']} if p['purl'] else {}),
            **({'licenses': [{'license': {'name': x}} for x in p['licenses']]} if p['licenses'] else {}),
            'properties': [{'name': 'virtual-plumber:ecosystem', 'value': p['ecosystem']}]})
        if not p['dev']:
            component['scope'] = 'required'
        place = {'name': 'virtual-plumber:file', 'value': p['file']}
        if place not in component['properties']:
            component['properties'].append(place)
        edges.setdefault(ref(p), set()).update(by_id[p['file'], d] for d in p['depends_on'] if (p['file'], d) in by_id)
        if p['direct'] is not False:
            direct.add(ref(p))
    root = f"{scan['repository']}@{scan['commit'] or branch}"
    return {
        'bomFormat': 'CycloneDX', 'specVersion': '1.5', 'serialNumber': f'urn:uuid:{uuid.uuid4()}', 'version': 1,
        'metadata': {
            'timestamp': scan['timestamp'],
            'tools': {'components': [{'type': 'application', 'name': 'Virtual Plumber'}, {'type': 'application', 'name': 'Trivy'}]},
            'component': {'type': 'application', 'bom-ref': root, 'name': scan['repository'], 'version': scan['commit'] or branch}},
        'components': list(components.values()),
        'dependencies': [{'ref': root, 'dependsOn': sorted(direct)}]
        + [{'ref': r, 'dependsOn': sorted(targets)} for r, targets in edges.items()],
    }
