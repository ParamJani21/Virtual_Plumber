"""Figures for the overview page."""

from datetime import datetime, timedelta, timezone

from modules.findings import SEVERITIES, count_by_severity
from modules.history import get_scan_history
from modules.vulnerabilities import active_items


def _day(scan):
    try:
        return datetime.fromisoformat(scan['timestamp'].replace('Z', '+00:00')).date()
    except ValueError:
        return None


def get_overview_data(user, days=14):
    scans = get_scan_history(user)
    completed = [s for s in scans if s['scan_status'] == 'completed']

    open_items = active_items(user)
    totals = count_by_severity(open_items)
    by_repository = {}
    for item in open_items:
        by_repository.setdefault(item['repository'], dict.fromkeys(SEVERITIES, 0))[item['severity']] += 1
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
        'open_findings': len(open_items),
        'overdue': sum(i['overdue'] for i in open_items),
        'repositories_scanned': len({s['repository'].lower() for s in completed if not s['is_pr_scan']}),
        'scans_total': len(completed),
        'scans_active': sum(s['scan_status'] in ('pending', 'running') for s in scans),
        'scans_failed': sum(s['scan_status'] == 'failed' for s in scans),
        'top_repositories': [{'repository': r, 'severity': c} for r, c in top if any(c.values())][:6],
        'trend': [{'date': d.isoformat(), **v} for d, v in trend.items()],
        'recent': scans[:8],
    }
