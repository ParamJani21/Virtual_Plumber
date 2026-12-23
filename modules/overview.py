"""Figures for the overview page."""

from datetime import datetime, timedelta, timezone

from modules.findings import SEVERITIES
from modules.history import get_scan_history


def _day(scan):
    try:
        return datetime.fromisoformat(scan['timestamp'].replace('Z', '+00:00')).date()
    except ValueError:
        return None


def get_overview_data(user, days=14):
    scans = get_scan_history(user)
    completed = [s for s in scans if s['scan_status'] == 'completed']

    # Current exposure: the latest scan of each branch, pull requests excluded.
    latest = {}
    for scan in completed:
        if not scan['is_pr_scan']:
            latest.setdefault((scan['repository'].lower(), scan['branch']), scan)
    totals = {s: sum(scan['severity'][s] for scan in latest.values()) for s in SEVERITIES}

    by_repository = {}
    for scan in latest.values():
        row = by_repository.setdefault(scan['repository'], dict.fromkeys(SEVERITIES, 0))
        for severity in SEVERITIES:
            row[severity] += scan['severity'][severity]
    top = sorted(by_repository.items(), key=lambda kv: [-kv[1][s] for s in SEVERITIES])

    today = datetime.now(timezone.utc).date()
    trend = {today - timedelta(days=n): {'scans': 0, 'findings': 0} for n in reversed(range(days))}
    for scan in completed:
        bucket = trend.get(_day(scan))
        if bucket:
            bucket['scans'] += 1
            bucket['findings'] += scan['total_findings']

    return {
        'severity': totals,
        'open_findings': sum(totals.values()),
        'repositories_scanned': len({key[0] for key in latest}),
        'scans_total': len(completed),
        'scans_active': sum(s['scan_status'] in ('pending', 'running') for s in scans),
        'scans_failed': sum(s['scan_status'] == 'failed' for s in scans),
        'top_repositories': [{'repository': r, 'severity': c} for r, c in top if any(c.values())][:6],
        'trend': [{'date': d.isoformat(), **v} for d, v in trend.items()],
        'recent': scans[:8],
    }
