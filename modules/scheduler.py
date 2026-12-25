"""Runs scheduled scans and daily backups in the background."""

import json
import logging
import re
import threading
import time
from datetime import datetime, timedelta

from auth.utils import log_audit_event
from models.database import AppSetting, User, db
from modules import exploits
from modules.backup import BackupError, backup_due, create_backup
from modules.control_apis import queue_repositories
from modules.repos import GitHubError, get_repositories
from modules.scanners import SCANNERS
from modules.settings import github_connected
from validators.input_validators import InputError

logger = logging.getLogger(__name__)

FREQUENCIES = ('off', 'daily', 'weekly')
RETRY_SECONDS = 600
_KEY, _LAST_KEY = 'scan_schedule', 'scan_schedule_last'
_DEFAULT = {'frequency': 'daily', 'time': '02:00', 'weekday': 0, 'scan_types': ['sats', 'sbom', 'secret', 'config']}
_retry_at = {}
_stop = threading.Event()


def get_schedule():
    row = db.session.get(AppSetting, _KEY)
    return {**_DEFAULT, **(json.loads(row.value) if row else {})}


def _store(key, value):
    row = db.session.get(AppSetting, key)
    if row is None:
        db.session.add(AppSetting(key=key, value=value))
    else:
        row.value = value


def save_schedule(frequency, at, weekday, scan_types):
    if frequency not in FREQUENCIES:
        raise InputError('Invalid frequency')
    if not re.fullmatch(r'([01][0-9]|2[0-3]):[0-5][0-9]', at):
        raise InputError('Enter the time as HH:MM')
    if type(weekday) is not int or not 0 <= weekday <= 6:
        raise InputError('Invalid weekday')
    _store(_KEY, json.dumps({'frequency': frequency, 'time': at, 'weekday': weekday, 'scan_types': scan_types}))
    # A time that has already passed today counts from the next occurrence.
    _store(_LAST_KEY, datetime.now().isoformat())
    db.session.commit()


def latest_slot(schedule, now):
    """The last time (in the server's time zone) the schedule was due."""
    hour, minute = map(int, schedule['time'].split(':'))
    slot = now.replace(hour=hour, minute=minute, second=0, microsecond=0)
    if schedule['frequency'] == 'weekly':
        slot -= timedelta(days=(now.weekday() - schedule['weekday']) % 7)
        return slot if slot <= now else slot - timedelta(days=7)
    return slot if slot <= now else slot - timedelta(days=1)


def next_run(now=None):
    schedule, now = get_schedule(), now or datetime.now()
    if schedule['frequency'] == 'off':
        return None
    return latest_slot(schedule, now) + timedelta(days=7 if schedule['frequency'] == 'weekly' else 1)


def run_due_scans(app, now=None):
    """Queue the scheduled scans if they are due. Returns how many were queued.

    A run missed while the app was off is made up for once, at the next start.
    """
    schedule, now = get_schedule(), now or datetime.now()
    if schedule['frequency'] == 'off':
        return 0
    last = db.session.get(AppSetting, _LAST_KEY)
    if last is None:  # first start
        _store(_LAST_KEY, now.isoformat())
        db.session.commit()
        return 0
    if datetime.fromisoformat(last.value) >= latest_slot(schedule, now):
        return 0
    if not github_connected():
        return 0  # made up for once GitHub is connected
    admin = User.query.filter_by(role='admin').order_by(User.id).first()
    if admin is None:
        return 0
    repos = get_repositories()  # not recorded as done if GitHub cannot be reached
    _store(_LAST_KEY, now.isoformat())
    db.session.commit()
    types = [t for t in schedule['scan_types'] if t in SCANNERS]
    queued, skipped = queue_repositories(app, admin.id, repos, types)
    log_audit_event(action='SCHEDULED_SCAN', resource_type='repository',
                    new_value={'queued': len(queued), 'skipped': skipped, 'scan_types': types})
    logger.info('Scheduled scan: %d queued, %d skipped', len(queued), skipped)
    return len(queued)


def _attempt(name, function):
    if _retry_at.get(name, 0) > time.monotonic():
        return
    try:
        function()
    except (GitHubError, BackupError, exploits.ExploitDataError) as e:
        logger.warning('%s failed, trying again in 10 minutes: %s', name, e)
        _retry_at[name] = time.monotonic() + RETRY_SECONDS
    except Exception:
        logger.exception('%s failed', name)
        _retry_at[name] = time.monotonic() + RETRY_SECONDS


def _run(app):
    while not _stop.is_set():
        with app.app_context():
            _attempt('Backup', lambda: create_backup() if backup_due() else None)
            _attempt('Attack data', lambda: exploits.update() if exploits.due() else None)
            _attempt('Scheduled scan', lambda: run_due_scans(app))
        _stop.wait(30)


def start(app):
    threading.Thread(target=_run, args=(app,), name='scheduler', daemon=True).start()


def stop():
    _stop.set()
