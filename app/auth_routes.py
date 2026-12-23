"""Authentication routes: login, logout and password change."""

import json
import os
from datetime import datetime

import bcrypt
from flask import Blueprint, g, jsonify, redirect, render_template, request, session, url_for

from app import initial_password_path
from auth.utils import end_all_sessions, log_audit_event, log_failed_login, start_session
from models.database import User, db
from modules.ratelimit import RateLimiter
from validators.input_validators import InputError, require_object, validate_password_strength

auth_bp = Blueprint('auth', __name__, url_prefix='/auth')

# Failed logins per client address. Accounts also lock after 5 failures.
login_failures = RateLimiter(limit=20, window_seconds=300)
password_attempts = RateLimiter(limit=5, window_seconds=300)

LOGIN_ERROR = 'Invalid credentials, or the account is temporarily locked'
# Compared against when the user does not exist, so both paths cost the same.
_DUMMY_HASH = bcrypt.hashpw(b'unused', bcrypt.gensalt(rounds=12))


def _error(message, status):
    return jsonify({'status': 'error', 'error': message, 'message': message}), status


def _payload():
    if request.is_json:
        return require_object(request.get_json())
    return request.form


def _password(data, name):
    value = data.get(name) or ''
    if not isinstance(value, str) or len(value) > 512:
        raise InputError('Invalid password')
    return value


@auth_bp.route('/login', methods=['GET'])
def login_page():
    if g.current_user:
        return redirect(url_for('main.dashboard'))
    return render_template('login.html')


@auth_bp.route('/login', methods=['POST'])
def login():
    client = request.remote_addr or 'unknown'
    if login_failures.blocked(client):
        return _error('Too many failed attempts. Try again in a few minutes.', 429)

    data = _payload()
    username = data.get('username') or ''
    password = _password(data, 'password')
    if not isinstance(username, str) or not username.strip() or not password:
        return _error('Enter your username and password', 400)
    username = username.strip()[:255]

    user = User.query.filter_by(username=username).first()
    if user is None:
        bcrypt.checkpw(password.encode('utf-8')[:72], _DUMMY_HASH)
        authenticated = False
    else:
        # Always run the comparison so a lockout is not visible by timing.
        authenticated = user.check_password(password)
        if user.is_locked() or user.account_status == 'disabled':
            authenticated = False
        elif not authenticated:
            user.increment_failed_login()

    if not authenticated:
        login_failures.hit(client)
        log_failed_login(username, client)
        return _error(LOGIN_ERROR, 401)

    user.reset_failed_login()
    start_session(user)
    log_audit_event(user_id=user.id, action='LOGIN_SUCCESS', resource_type='authentication')
    target = 'auth.change_password_page' if user.is_first_login else 'main.dashboard'
    return jsonify({'status': 'success', 'first_login': bool(user.is_first_login),
                    'redirect': url_for(target)})


@auth_bp.route('/logout', methods=['POST'])
def logout():
    user = g.current_user
    log_audit_event(user_id=user.id, action='LOGOUT', resource_type='authentication')
    end_all_sessions(user.id)
    session.clear()
    return jsonify({'status': 'success', 'redirect': url_for('auth.login_page')})


@auth_bp.route('/change-password', methods=['GET'])
def change_password_page():
    return render_template('change_password.html', first_login=g.current_user.is_first_login)


@auth_bp.route('/change-password', methods=['POST'])
def change_password():
    user = g.current_user
    data = _payload()
    current = _password(data, 'current_password')
    new = _password(data, 'new_password')
    confirm = _password(data, 'confirm_password')

    if password_attempts.blocked(user.id):
        return _error('Too many attempts. Try again in a few minutes.', 429)
    if not current or not user.check_password(current):
        password_attempts.hit(user.id)
        log_audit_event(action='PASSWORD_CHANGE_FAILED', resource_type='authentication',
                        status='failure', error_message='Invalid current password')
        return _error('Current password is incorrect', 400)
    if new != confirm:
        return _error('Passwords do not match', 400)

    try:
        history = json.loads(user.password_history or '[]')
    except json.JSONDecodeError:
        history = []
    valid, message = validate_password_strength(
        new, username=user.username, old_passwords=[user.password_hash] + history)
    if not valid:
        return _error(message, 400)

    user.add_to_password_history(user.password_hash)
    user.password_hash = User.hash_password(new)
    user.password_changed_at = datetime.utcnow()
    user.is_first_login = False
    db.session.commit()

    if user.role == 'admin' and os.path.exists(initial_password_path()):
        os.unlink(initial_password_path())

    # Sign out every other device, then continue with a fresh session here.
    end_all_sessions(user.id)
    start_session(user)
    log_audit_event(user_id=user.id, action='PASSWORD_CHANGED', resource_type='authentication')
    return jsonify({'status': 'success', 'message': 'Password changed',
                    'redirect': url_for('main.dashboard')})


@auth_bp.route('/status', methods=['GET'])
def auth_status():
    return jsonify({'authenticated': True, 'user': g.current_user.to_dict()})
