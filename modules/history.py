"""Scan history: stored results combined with scans still in the database."""

import json
import logging
import os
import threading

from models.database import ScanHistory
from modules import paths
from modules.access import can_see, visible_filter
from modules.findings import SEVERITIES, normalize_severity
from modules.fp_manager import (
    apply_suppressions, is_suppressed, load_suppressions, request_states,
)
from utils.fingerprint import finding_fingerprint, legacy_fingerprint
from validators.input_validators import is_valid_scan_id

logger = logging.getLogger(__name__)

_cache = {}  # scan id -> (mtime, entry, [(fingerprint, legacy, severity)])
_cache_lock = threading.Lock()


def _merged_path(scan_id):
    return os.path.join(paths.SCANS_DIR, scan_id, 'merged.json')


def read_result(scan_id):
    try:
        with open(_merged_path(scan_id), encoding='utf-8') as f:
            data = json.load(f)
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) and isinstance(data.get('findings'), list) else None


def repository_name(owner, name):
    return f'{owner}/{name}' if owner and name else name or 'Unknown repository'


def _tools(data):
    """Tool states. Older results only recorded the number of findings."""
    if isinstance(data.get('tools'), dict):
        return data['tools']
    breakdown = (data.get('summary') or {}).get('tool_breakdown') or {}
    return {tool: {'status': 'unknown', 'findings': count} for tool, count in breakdown.items()}


def _incomplete(tools):
    return any(info.get('status') in ('failed', 'skipped', 'partial') for info in tools.values())


def _summarise(scan_id, mtime):
    with _cache_lock:
        cached = _cache.get(scan_id)
    if cached and cached[0] == mtime:
        return cached
    data = read_result(scan_id)
    if data is None:
        return None
    repo = repository_name(data.get('repo_owner'), data.get('repo_name'))
    entry = {
        'scan_id': scan_id,
        'timestamp': str(data.get('timestamp') or ''),
        'repository': repo,
        'branch': data.get('repo_branch') or '',
        'commit': data.get('commit'),
        'is_pr_scan': bool(data.get('is_pr_scan')),
        'pr_number': data.get('pr_number'),
        'pr_title': data.get('pr_title'),
        'scan_types': data.get('scan_types') or [],
        'scan_status': 'completed',
        'incomplete': _incomplete(_tools(data)),
        'error': None,
    }
    marks = [(finding_fingerprint(f, repo), legacy_fingerprint(f), normalize_severity(f.get('severity')))
             for f in data['findings'] if isinstance(f, dict)]
    result = (mtime, entry, marks)
    with _cache_lock:
        _cache[scan_id] = result
    return result


def get_scan_history(user=None):
    """Scans the user may see (all without a user), newest first.

    Accepted false positives are not counted.
    """
    visible = visible_filter(user) if user else lambda repository: True
    suppressions = load_suppressions()
    scans, seen = [], set()
    if os.path.isdir(paths.SCANS_DIR):
        for item in os.scandir(paths.SCANS_DIR):
            if not is_valid_scan_id(item.name) or not item.is_dir(follow_symlinks=False):
                continue
            try:
                mtime = os.stat(_merged_path(item.name)).st_mtime_ns
            except OSError:
                continue
            summary = _summarise(item.name, mtime)
            if summary is None:
                continue
            _, entry, marks = summary
            seen.add(item.name)
            if not visible(entry['repository']):
                continue
            severity, suppressed = dict.fromkeys(SEVERITIES, 0), 0
            for fingerprint, old, level in marks:
                if is_suppressed(suppressions, entry['repository'], fingerprint, old):
                    suppressed += 1
                else:
                    severity[level] += 1
            scans.append({**entry, 'severity': severity, 'suppressed': suppressed,
                          'total_findings': sum(severity.values())})
    with _cache_lock:
        for stale in set(_cache) - seen:
            del _cache[stale]

    for row in ScanHistory.query.filter(ScanHistory.scan_status.notin_(('completed', 'deleted'))):
        if row.scan_id in seen or not visible(repository_name(row.repo_owner, row.repo_name)):
            continue
        details = row.to_dict()
        scans.append({
            'scan_id': row.scan_id,
            'timestamp': row.created_at.isoformat(timespec='seconds') + 'Z',
            'repository': repository_name(row.repo_owner, row.repo_name),
            'branch': row.repo_branch or '', 'commit': row.commit_sha,
            'is_pr_scan': bool(row.is_pr_scan), 'pr_number': row.pr_number, 'pr_title': row.pr_title,
            'scan_types': details['scan_types'], 'scan_status': row.scan_status,
            'incomplete': False, 'error': details['summary'].get('error'),
            'severity': dict.fromkeys(SEVERITIES, 0), 'suppressed': 0, 'total_findings': 0,
        })
    scans.sort(key=lambda s: s['timestamp'], reverse=True)
    return scans


def load_scan(scan_id, user):
    """Stored result of a scan, or None if missing or not visible to the user."""
    data = read_result(scan_id) if is_valid_scan_id(scan_id) else None
    if data is None or not can_see(user, repository_name(data.get('repo_owner'), data.get('repo_name'))):
        return None
    return data


# Fields sent to the browser. Raw scanner output, which older versions stored
# next to these, can contain live credentials and is never served.
_FINDING_FIELDS = ('id', 'file', 'line', 'type', 'title', 'message', 'severity', 'category', 'cwe',
                   'sources', 'details', 'snippet', 'suppressed', 'new')


def get_scan_details(scan_id, user):
    """A scan with its findings, ready for display, or None."""
    data = load_scan(scan_id, user)
    if data is None:
        return None
    repo = repository_name(data.get('repo_owner'), data.get('repo_name'))
    findings = apply_suppressions([f for f in data['findings'] if isinstance(f, dict)], repo)
    states = request_states(findings, repo)
    severity, categories = dict.fromkeys(SEVERITIES, 0), {}
    output = []
    for finding in findings:
        finding['severity'] = normalize_severity(finding.get('severity'))
        if not finding['suppressed']:
            severity[finding['severity']] += 1
            category = finding.get('category') or 'code'
            categories[category] = categories.get(category, 0) + 1
        public = {k: finding.get(k) for k in _FINDING_FIELDS}
        public['fp_status'] = states.get(finding_fingerprint(finding, repo))
        output.append(public)
    tools = _tools(data)
    return {
        'scan_id': scan_id, 'timestamp': data.get('timestamp'), 'repository': repo,
        'branch': data.get('repo_branch'), 'commit': data.get('commit'),
        'is_pr_scan': bool(data.get('is_pr_scan')), 'pr_number': data.get('pr_number'),
        'pr_title': data.get('pr_title'), 'baseline': data.get('baseline'),
        'scan_types': data.get('scan_types') or [], 'packages': data.get('packages'), 'tools': tools, 'incomplete': _incomplete(tools),
        'severity': severity, 'categories': categories,
        'total_findings': sum(severity.values()),
        'suppressed': sum(1 for f in findings if f['suppressed']),
        'findings': output,
    }
