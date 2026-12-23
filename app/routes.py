"""Pages, scan and settings APIs, and the GitHub webhook."""

import hashlib
import hmac

from flask import Blueprint, abort, current_app, g, jsonify, redirect, render_template, request, url_for

from auth.decorators import require_admin, require_role
from auth.utils import get_audit_log_users, get_audit_logs, log_audit_event
from modules import settings
from modules.control_apis import ScanRejected, delete_scan, queue_scan
from modules.fp_manager import pending_count
from modules.history import get_scan_details, get_scan_history
from modules.overview import get_overview_data
from modules.pr_scan_handler import SCANNED_ACTIONS, handle_pull_request
from modules.ratelimit import RateLimiter
from modules.repos import (
    GitHubError, find_repository, get_repositories, get_repository_branches, get_repository_stats,
)
from modules.scanners import find_tool, tool_availability
from validators.input_validators import (
    InputError, bool_field, is_valid_branch, is_valid_owner, is_valid_repo, is_valid_scan_id,
    is_valid_sha, require_object, scan_types_field, text_field,
)

bp = Blueprint('main', __name__)

webhook_failures = RateLimiter(limit=30, window_seconds=60)
CATEGORIES = ('code', 'dependencies', 'secrets')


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
    return render_template('dashboard.html', user=g.current_user)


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
    return jsonify(get_overview_data())


# ------------------------------------------------------------- Repositories

@bp.route('/api/repos')
def api_repos():
    try:
        repos = get_repositories(refresh=request.args.get('refresh') == '1')
    except GitHubError as e:
        return jsonify({'repos': [], 'stats': None, 'error': str(e)})
    return jsonify({'stats': get_repository_stats(repos), 'repos': repos, 'error': None})


@bp.route('/api/branches/<int:repo_id>')
@require_role('admin', 'operator')
def api_branches(repo_id):
    try:
        repo = find_repository(repo_id=repo_id)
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
        repo = find_repository(repo_id=repo_id)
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
        repos = get_repositories()
    except GitHubError as e:
        return _error(str(e), 502)
    app = current_app._get_current_object()
    queued, skipped = [], 0
    for repo in repos:
        try:
            queued.append(queue_scan(app, g.current_user.id, repo, repo['branch'], scan_types))
        except ScanRejected:
            skipped += 1
    log_audit_event(action='SCAN_ALL_TRIGGERED', resource_type='repository',
                    new_value={'queued': len(queued), 'skipped': skipped, 'scan_types': scan_types})
    message = f'{len(queued)} scan(s) queued' + (f', {skipped} skipped' if skipped else '')
    return jsonify({'status': 'success', 'message': message, 'scan_ids': queued}), 202


# ------------------------------------------------------------------ History

@bp.route('/api/history')
def api_history():
    return jsonify({'scans': get_scan_history()})


@bp.route('/api/history/<scan_id>')
def api_scan_details(scan_id):
    details = get_scan_details(scan_id)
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
    details = get_scan_details(request.args.get('scan_id', ''))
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
    return jsonify({**settings.public_settings(), 'tools': tool_availability(),
                    'snyk_installed': bool(find_tool('snyk'))})


@bp.route('/api/settings/github', methods=['POST'])
@require_admin
def api_save_github():
    data = require_object(request.get_json())
    changed = settings.save_github_settings(
        app_id=text_field(data, 'github_app_id', 64),
        app_name=text_field(data, 'github_app_name', 100),
        private_key=text_field(data, 'github_private_key', 20000, multiline=True),
        ngrok_token=text_field(data, 'ngrok_token', 512),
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
                            text_field(data, 'pr_block_severity', 20, required=True).upper())
    log_audit_event(action='PR_SETTINGS_UPDATED', resource_type='settings',
                    old_value=old, new_value=settings.get_pr_policy())
    return jsonify({'status': 'success', 'message': 'Pull request policy saved'})


@bp.route('/api/settings/ngrok', methods=['POST'])
@require_admin
def api_save_ngrok():
    subdomain = settings.save_ngrok_subdomain(text_field(require_object(request.get_json()), 'subdomain', 63))
    log_audit_event(action='NGROK_SETTINGS_UPDATED', resource_type='settings', new_value={'subdomain': subdomain})
    return jsonify({'status': 'success', 'message': 'Saved. Restart the application to apply it.'})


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
        repository, pull = payload['repository'], payload['pull_request']
        repo = {'id': repository['id'], 'name': repository['name'], 'owner': repository['owner']['login']}
        pr = {'number': pull['number'], 'title': str(pull.get('title') or ''),
              'sha': pull['head']['sha'], 'branch': pull['head']['ref']}
    except (KeyError, TypeError):
        return _error('Malformed event')
    if not (is_valid_owner(repo['owner']) and is_valid_repo(repo['name']) and is_valid_sha(pr['sha'])
            and is_valid_branch(pr['branch']) and type(pr['number']) is int and pr['number'] > 0):
        return _error('Malformed event')
    try:
        scan_id = handle_pull_request(repo, pr, payload['action'])
    except ScanRejected as e:
        return _error(str(e), 503)
    return jsonify({'status': 'success', 'scan_id': scan_id,
                    'message': 'Scan queued' if scan_id else 'Pull request scans are disabled'}), 202
