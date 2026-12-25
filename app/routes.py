"""Pages, scan and settings APIs, and the GitHub webhook."""

import hashlib
import hmac
import json
import secrets
import time

from flask import Blueprint, abort, current_app, g, jsonify, redirect, render_template, request, session, url_for

from auth.decorators import require_admin, require_role
from auth.utils import get_audit_log_users, get_audit_logs, log_audit_event
from modules import assistant, backup, exploits, github_setup, https, sample, sandbox, scheduler, settings
from modules.access import can_see, visible_filter
from modules.control_apis import ScanRejected, delete_scan, queue_repositories, queue_scan
from modules.fp_manager import pending_count
from modules.history import get_scan_details, get_scan_history
from modules.overview import get_overview_data
from modules.pr_scan_handler import SCANNED_ACTIONS, handle_pull_request, parse_pull_request
from modules.ratelimit import RateLimiter
from modules.repos import (
    GitHubError, clear_caches, find_repository, get_repositories, get_repository_branches, get_repository_stats,
)
from modules.scanners import find_tool, tool_availability
from modules.vulnerabilities import get_fix_days
from validators.input_validators import (
    InputError, bool_field, is_valid_branch, is_valid_owner, is_valid_repo, is_valid_scan_id,
    require_object, scan_types_field, text_field,
)

bp = Blueprint('main', __name__)

webhook_failures = RateLimiter(limit=30, window_seconds=60)
CATEGORIES = ('code', 'dependencies', 'secrets', 'config')


def _error(message, status=400):
    return jsonify({'status': 'error', 'message': message}), status


# -------------------------------------------------------------------- Pages

@bp.route('/')
def index():
    return redirect(url_for('main.dashboard' if g.current_user else 'auth.login_page'))


@bp.route('/login')
def login_alias():
    return redirect(url_for('auth.login_page'))


@bp.route('/dashboard')
def dashboard():
    return render_template('dashboard.html', user=g.current_user, sample=sample.loaded(), ai=assistant.enabled())


@bp.route('/false-positives')
def fp_management_page():
    return redirect(url_for('main.dashboard') + '#false-positives')


@bp.route('/scan-detail/<scan_id>')
def scan_detail_page(scan_id):
    if not is_valid_scan_id(scan_id):
        abort(404)
    return render_template('scan_detail.html', user=g.current_user, scan_id=scan_id)


# ----------------------------------------------------------------- Overview

@bp.route('/api/me')
def api_me():
    return jsonify({**g.current_user.to_dict(), 'pending_reviews': pending_count(g.current_user)})


@bp.route('/api/overview')
def api_overview():
    return jsonify(get_overview_data(g.current_user))


# ------------------------------------------------------------- Repositories

def _visible_repositories(refresh=False):
    visible = visible_filter(g.current_user)
    return [r for r in get_repositories(refresh=refresh) if visible(r['full_name'])]


def _repository(repo_id):
    repo = find_repository(repo_id=repo_id)
    return repo if repo and can_see(g.current_user, repo['full_name']) else None


@bp.route('/api/repos')
def api_repos():
    visible, error = visible_filter(g.current_user), None
    repos = [r for r in sample.repositories() if visible(r['full_name'])]
    try:
        repos += _visible_repositories(refresh=request.args.get('refresh') == '1')
    except GitHubError as e:
        error = str(e)
    return jsonify({'stats': get_repository_stats(repos) if repos or not error else None, 'repos': repos, 'error': error,
                    'connected': settings.github_connected()})


@bp.route('/api/branches/<int:repo_id>')
@require_role('admin', 'operator')
def api_branches(repo_id):
    try:
        repo = _repository(repo_id)
        if repo is None:
            return _error('Repository not found', 404)
        return jsonify({'branches': get_repository_branches(repo), 'default': repo['branch']})
    except GitHubError as e:
        return _error(str(e), 502)


@bp.route('/api/repos/scan', methods=['POST'])
@require_role('admin', 'operator')
def api_scan_repository():
    data = require_object(request.get_json())
    scan_types = scan_types_field(data)
    repo_id = data.get('repo_id')
    if isinstance(repo_id, bool) or not isinstance(repo_id, (int, str)):
        raise InputError('repo_id is required')
    try:
        # Names and URLs always come from GitHub, never from the client.
        repo = _repository(repo_id)
    except GitHubError as e:
        return _error(str(e), 502)
    if repo is None:
        return _error('Repository not found', 404)
    branch = text_field(data, 'branch', 255) or repo['branch']
    if not is_valid_branch(branch):
        raise InputError('Invalid branch name')
    app = current_app._get_current_object()
    try:
        scan_id = queue_scan(app, g.current_user.id, repo, branch, scan_types)
    except ScanRejected as e:
        return _error(str(e), 409)
    log_audit_event(action='SCAN_TRIGGERED', resource_type='repository', resource_id=repo['full_name'],
                    new_value={'scan_id': scan_id, 'branch': branch, 'scan_types': scan_types})
    return jsonify({'status': 'success', 'message': 'Scan queued', 'scan_id': scan_id}), 202


@bp.route('/api/repos/scan-all', methods=['POST'])
@require_role('admin', 'operator')
def api_scan_all():
    scan_types = scan_types_field(require_object(request.get_json()))
    try:
        repos = _visible_repositories()
    except GitHubError as e:
        return _error(str(e), 502)
    app = current_app._get_current_object()
    queued, skipped = queue_repositories(app, g.current_user.id, repos, scan_types)
    log_audit_event(action='SCAN_ALL_TRIGGERED', resource_type='repository',
                    new_value={'queued': len(queued), 'skipped': skipped, 'scan_types': scan_types})
    message = f'{len(queued)} scan(s) queued' + (f', {skipped} skipped' if skipped else '')
    return jsonify({'status': 'success', 'message': message, 'scan_ids': queued}), 202


# ------------------------------------------------------------------ History

@bp.route('/api/history')
def api_history():
    return jsonify({'scans': get_scan_history(g.current_user)})


@bp.route('/api/history/<scan_id>')
def api_scan_details(scan_id):
    details = get_scan_details(scan_id, g.current_user)
    return jsonify(details) if details else _error('Scan not found', 404)


@bp.route('/api/history/delete', methods=['POST'])
@require_admin
def api_delete_history():
    scan_ids = require_object(request.get_json()).get('scan_ids')
    if not isinstance(scan_ids, list) or not 1 <= len(scan_ids) <= 500 \
            or not all(is_valid_scan_id(s) for s in scan_ids):
        raise InputError('scan_ids must list between 1 and 500 scans')
    deleted = [s for s in scan_ids if delete_scan(s)]
    log_audit_event(action='SCANS_DELETED', resource_type='scan',
                    new_value={'count': len(deleted), 'scan_ids': deleted[:50]})
    return jsonify({'status': 'success', 'deleted': len(deleted),
                    'message': f'{len(deleted)} scan(s) deleted'})


@bp.route('/api/export-report')
def api_export_report():
    details = get_scan_details(request.args.get('scan_id', ''), g.current_user)
    if details is None:
        return _error('Scan not found', 404)
    wanted = [c for c in request.args.get('categories', '').split(',') if c in CATEGORIES] or list(CATEGORIES)
    findings = [f for f in details['findings'] if (f['category'] or 'code') in wanted and not f['suppressed']]
    log_audit_event(action='REPORT_EXPORTED', resource_type='scan', resource_id=details['scan_id'],
                    new_value={'categories': wanted})
    html = render_template('report.html', scan=details, findings=findings, categories=wanted)
    response = current_app.response_class(html, mimetype='text/html')
    response.headers['Content-Disposition'] = f"attachment; filename=\"report-{details['scan_id']}.html\""
    return response


# ----------------------------------------------------------------- Activity

@bp.route('/api/activity')
@require_admin
def api_activity():
    limit = max(1, min(200, request.args.get('limit', 50, type=int)))
    result = get_audit_logs(
        user_id=request.args.get('user_id', type=int),
        action=request.args.get('action') or None,
        days=max(0, min(3650, request.args.get('days', 30, type=int))),
        limit=limit,
        offset=max(0, min(10 ** 9, request.args.get('offset', 0, type=int))),
    )
    return jsonify(result)


@bp.route('/api/activity/users')
@require_admin
def api_activity_users():
    return jsonify(get_audit_log_users(days=max(0, min(3650, request.args.get('days', 30, type=int)))))


# ----------------------------------------------------------------- Settings

@bp.route('/api/settings')
@require_admin
def api_settings():
    next_run = scheduler.next_run()
    return jsonify({**settings.public_settings(), 'tools': tool_availability(),
                    'snyk_installed': bool(find_tool('snyk')), 'isolation': sandbox.level(),
                    'schedule': {**scheduler.get_schedule(), 'next_run': next_run.isoformat() if next_run else None},
                    'backup': backup.public_info(), 'fix_days': get_fix_days(), 'ai': assistant.get_settings(),
                    'sample_loaded': sample.loaded(), 'exploits': exploits.info(), 'https': _https_info()})


def _https_info():
    try:
        names, addresses = https.hosts(), https.addresses()
    except https.HttpsError as e:
        return {'hosts': '', 'addresses': [], 'running': False, 'error': str(e), 'fixed_in_env': https.fixed_in_env()}
    return {'hosts': ', '.join(names), 'addresses': addresses, 'running': https.running(), 'error': None,
            'fixed_in_env': https.fixed_in_env(), 'suggestion': https.suggestion(),
            'own_certificate': https.own_certificate(), 'port': https.port()}


@bp.route('/api/settings/network', methods=['POST'])
@require_admin
def api_save_network():
    names = text_field(require_object(request.get_json()), 'hosts', 1000)
    old = _https_info()['hosts']
    try:
        https.configure(current_app._get_current_object(), names)
    except https.HttpsError as e:
        return _error(str(e))
    log_audit_event(action='NETWORK_ACCESS_UPDATED', resource_type='settings', old_value={'hosts': old},
                    new_value={'hosts': names})
    return jsonify({'status': 'success', 'message': f'Colleagues can now open {https.addresses()[0]}' if names else 'Only this computer can connect now'})


@bp.route('/api/settings/network/certificate')
@require_admin
def api_network_certificate():
    content = https.read_authority_certificate() if not https.own_certificate() else None
    if content is None:
        return _error('There is no certificate yet. Turn network access on first.', 404)
    response = current_app.response_class(content, mimetype='application/x-x509-ca-cert')
    response.headers['Content-Disposition'] = 'attachment; filename="root.crt"'
    return response


@bp.route('/api/settings/schedule', methods=['POST'])
@require_admin
def api_save_schedule():
    data = require_object(request.get_json())
    old = scheduler.get_schedule()
    scheduler.save_schedule(text_field(data, 'frequency', 10, required=True), text_field(data, 'time', 5, required=True),
                            data.get('weekday'), scan_types_field(data))
    log_audit_event(action='SCHEDULE_UPDATED', resource_type='settings', old_value=old, new_value=scheduler.get_schedule())
    return jsonify({'status': 'success', 'message': 'Schedule saved'})


@bp.route('/api/backup', methods=['POST'])
@require_admin
def api_backup():
    try:
        name = backup.create_backup()
    except backup.BackupError as e:
        return _error(str(e), 500)
    log_audit_event(action='BACKUP_CREATED', resource_type='backup', resource_id=name)
    return jsonify({'status': 'success', 'message': f'Created {name}'})


@bp.route('/api/settings/github/app', methods=['POST'])
@require_admin
def api_create_github_app():
    """First step of creating the GitHub App: what the browser sends to GitHub."""
    if settings.github_connected():
        return _error('A GitHub App is already connected', 409)
    organisation = text_field(require_object(request.get_json()), 'organisation', 100)
    state = secrets.token_urlsafe(32)
    action, manifest = github_setup.form(request.host_url.rstrip('/'), organisation, state)
    session['github_setup'] = [state, int(time.time())]
    return jsonify({'action': action, 'manifest': json.dumps(manifest)})


@bp.route('/github/app-created')
@require_admin
def github_app_created():
    """GitHub sends the browser here. `state` proves that this browser asked for it."""
    state, started = session.pop('github_setup', None) or ['', 0]
    if not state or not hmac.compare_digest(request.args.get('state', '').encode(), state.encode()) \
            or time.time() - started > github_setup.VALID_SECONDS or settings.github_connected():
        return redirect(url_for('main.dashboard') + '#settings?github=expired')
    try:
        slug = github_setup.finish(request.args.get('code', ''))
    except (GitHubError, InputError) as e:
        current_app.logger.error('The GitHub App could not be connected: %s', e)
        return redirect(url_for('main.dashboard') + '#settings?github=failed')
    log_audit_event(action='GITHUB_APP_CREATED', resource_type='settings', new_value={'app': slug})
    return redirect(github_setup.install_url(slug))


@bp.route('/github/app-installed')
def github_app_installed():
    clear_caches()
    return redirect(url_for('main.dashboard') + '#repositories')


@bp.route('/api/settings/github', methods=['POST'])
@require_admin
def api_save_github():
    data = require_object(request.get_json())
    changed = settings.save_github_settings(
        app_id=text_field(data, 'github_app_id', 64),
        app_name=text_field(data, 'github_app_name', 100),
        private_key=text_field(data, 'github_private_key', 20000, multiline=True),
        webhook_secret=text_field(data, 'webhook_secret', 512),
        snyk_token=text_field(data, 'snyk_token', 512),
    )
    if not changed:
        raise InputError('Nothing to save')
    log_audit_event(action='GITHUB_SETTINGS_UPDATED', resource_type='settings', new_value={'changed': changed})
    return jsonify({'status': 'success', 'message': 'Settings saved'})


@bp.route('/api/settings/pr-scan', methods=['POST'])
@require_admin
def api_save_pr_policy():
    data = require_object(request.get_json())
    old = settings.get_pr_policy()
    settings.save_pr_policy(bool_field(data, 'pr_scan_enabled'), bool_field(data, 'pr_block_enabled'),
                            text_field(data, 'pr_block_severity', 20, required=True).upper(),
                            bool_field(data, 'pr_new_only'))
    log_audit_event(action='PR_SETTINGS_UPDATED', resource_type='settings',
                    old_value=old, new_value=settings.get_pr_policy())
    return jsonify({'status': 'success', 'message': 'Pull request policy saved'})


# ------------------------------------------------------------------ Webhook

@bp.route('/github/webhook', methods=['POST'])
def github_webhook():
    """Receives GitHub events. Nothing is parsed before the signature checks out."""
    client = request.remote_addr or 'unknown'
    secret = settings.get_webhook_secret()
    if not secret:
        current_app.logger.error('Webhook rejected: GITHUB_WEBHOOK_SECRET is not configured')
        return _error('Webhook is not configured', 503)
    expected = 'sha256=' + hmac.new(secret.encode(), request.get_data(), hashlib.sha256).hexdigest()
    supplied = request.headers.get('X-Hub-Signature-256', '')
    if not hmac.compare_digest(supplied.encode(), expected.encode()):
        if webhook_failures.hit(client):
            current_app.logger.warning('Webhook signature mismatch from %s', client)
        return _error('Invalid signature', 403)

    event = request.headers.get('X-GitHub-Event', '')
    payload = require_object(request.get_json())
    if event != 'pull_request' or payload.get('action') not in SCANNED_ACTIONS:
        return jsonify({'status': 'success', 'message': 'Event ignored' if event != 'ping' else 'pong'})

    try:
        repository = payload['repository']
        repo = {'id': repository['id'], 'name': repository['name'], 'owner': repository['owner']['login']}
    except (KeyError, TypeError):
        return _error('Malformed event')
    pr = parse_pull_request(payload.get('pull_request'))
    if pr is None or not is_valid_owner(repo['owner']) or not is_valid_repo(repo['name']):
        return _error('Malformed event')
    try:
        scan_id = handle_pull_request(repo, pr, payload['action'])
    except ScanRejected as e:
        return _error(str(e), 503)
    return jsonify({'status': 'success', 'scan_id': scan_id,
                    'message': 'Scan queued' if scan_id else 'Pull request scans are disabled'}), 202
