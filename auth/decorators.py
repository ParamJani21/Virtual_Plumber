"""
Authentication and authorization.

Access is denied by default: `init_access_control` installs one hook that runs
before every request and only lets PUBLIC_ENDPOINTS through without a valid
session. `require_role` narrows individual routes further.
"""

import hmac
import secrets
from functools import wraps

from flask import g, jsonify, redirect, request, session, url_for
from werkzeug.exceptions import SecurityError

from auth.utils import load_session_user, log_audit_event

# Reachable without a session. Everything else needs one.
PUBLIC_ENDPOINTS = frozenset({
    'static', 'auth.login_page', 'auth.login', 'main.index', 'main.login_alias',
    'main.github_webhook',
})
# Reachable while a password change is still pending.
FIRST_LOGIN_ENDPOINTS = frozenset({
    'static', 'auth.change_password_page', 'auth.change_password', 'auth.logout',
})
# Authenticated by HMAC signature instead of a cookie, so CSRF does not apply.
CSRF_EXEMPT_ENDPOINTS = frozenset({'main.github_webhook'})

SAFE_METHODS = frozenset({'GET', 'HEAD', 'OPTIONS'})
ROLES = ('viewer', 'operator', 'admin')


def _wants_json():
    return request.path.startswith('/api/') or request.is_json


def _deny(status, message, code):
    return jsonify({'status': 'error', 'error': message, 'message': message, 'code': code}), status


def csrf_token():
    """The CSRF token bound to this browser session."""
    if 'csrf' not in session:
        session['csrf'] = secrets.token_urlsafe(32)
    return session['csrf']


def _csrf_ok():
    sent = request.headers.get('X-CSRF-Token') or request.form.get('csrf_token') or ''
    expected = session.get('csrf') or ''
    return bool(expected) and hmac.compare_digest(sent.encode(), expected.encode())


def init_access_control(app):
    @app.before_request
    def enforce_access():
        if isinstance(request.routing_exception, SecurityError):
            raise request.routing_exception  # a host name outside ALLOWED_HOSTS
        endpoint = request.endpoint
        g.current_user = None if endpoint == 'static' else load_session_user()
        user = g.current_user

        if user is None and endpoint not in PUBLIC_ENDPOINTS:
            if _wants_json():
                return _deny(401, 'Authentication required', 'AUTH_REQUIRED')
            return redirect(url_for('auth.login_page'))

        if request.method not in SAFE_METHODS and endpoint not in CSRF_EXEMPT_ENDPOINTS:
            if not _csrf_ok():
                return _deny(403, 'Your session has expired. Reload the page and try again.', 'CSRF_FAILED')

        if user is not None and user.is_first_login and endpoint not in FIRST_LOGIN_ENDPOINTS:
            if _wants_json():
                return _deny(403, 'Change your password before continuing', 'PASSWORD_CHANGE_REQUIRED')
            return redirect(url_for('auth.change_password_page'))
        return None


def require_role(*allowed_roles):
    """Restrict a route to the given roles."""
    unknown = set(allowed_roles) - set(ROLES)
    if unknown or not allowed_roles:
        raise ValueError(f'Invalid roles: {allowed_roles}')

    def decorator(f):
        @wraps(f)
        def wrapper(*args, **kwargs):
            user = g.get('current_user')
            if user is None:
                return _deny(401, 'Authentication required', 'AUTH_REQUIRED')
            if user.role not in allowed_roles:
                log_audit_event(action='ACCESS_DENIED', resource_type='authorization',
                                resource_id=f'{request.method} {request.path}'[:255], status='failure')
                return _deny(403, 'You do not have permission to do this', 'FORBIDDEN')
            return f(*args, **kwargs)
        return wrapper
    return decorator


require_admin = require_role('admin')
