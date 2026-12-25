"""Application factory."""

import logging
import os
import secrets
import stat
from datetime import datetime
from logging.handlers import RotatingFileHandler

from flask import Flask, jsonify, request
from flask.sessions import SecureCookieSessionInterface
from sqlalchemy import event, inspect, text
from werkzeug.exceptions import HTTPException
from werkzeug.middleware.proxy_fix import ProxyFix

from auth.decorators import csrf_token, init_access_control
from auth.utils import SESSION_LIFETIME
from models.database import User, UserPreferences, db
from models.false_positive import FalsePositiveRecord  # noqa: F401 (registers the table)
from modules import paths
from modules.branding import company_initials, company_name
from modules.env_config import env_config
from modules.fp_manager import FPError
from modules.log_safety import SafeFormatter
from utils.crypto_utils import ensure_encryption_key
from validators.input_validators import InputError

INITIAL_PASSWORD_FILE = 'initial-admin-password.txt'
# Shipped with earlier versions and therefore publicly known.
_PUBLISHED_PASSWORD = 'Securepass123@#'

CONTENT_SECURITY_POLICY = '; '.join([
    "default-src 'none'", "script-src 'self'", "style-src 'self'", "img-src 'self' data:",
    "font-src 'self'", "connect-src 'self'", "form-action 'self' https://github.com", "base-uri 'none'",
    "frame-ancestors 'none'",
])


class _SessionInterface(SecureCookieSessionInterface):
    """Marks the cookie Secure whenever the request arrived over HTTPS."""

    def get_cookie_secure(self, app):
        return app.config['SESSION_COOKIE_SECURE'] or request.is_secure


def initial_password_path():
    return os.path.join(paths.DATA_DIR, INITIAL_PASSWORD_FILE)


def _configure_logging():
    paths.ensure_private_dir(paths.LOGS_DIR)
    formatter = SafeFormatter('[%(asctime)s] %(levelname)s in %(module)s: %(message)s')
    root = logging.getLogger()
    for handler in root.handlers[:]:
        if getattr(handler, '_virtual_plumber', False):
            root.removeHandler(handler)
            handler.close()
    for handler in (
        RotatingFileHandler(os.path.join(paths.LOGS_DIR, 'app.log'), maxBytes=5 * 1024 * 1024,
                            backupCount=3, encoding='utf-8'),
        logging.StreamHandler(),
    ):
        handler.setFormatter(formatter)
        handler._virtual_plumber = True
        root.addHandler(handler)
    root.setLevel(logging.INFO)


def _secret_key():
    key = env_config.get_setting('FLASK_SECRET_KEY')
    if len(key) < 32:
        key = secrets.token_hex(32)
        env_config.save_setting('FLASK_SECRET_KEY', key)
    return key


def _add_missing_columns():
    """Bring tables created by an earlier version up to date."""
    inspector = inspect(db.engine)
    for table in db.metadata.sorted_tables:
        existing = {c['name'] for c in inspector.get_columns(table.name)}
        for column in table.columns:
            if column.name not in existing:
                kind = column.type.compile(db.engine.dialect)
                # Names come from the model definitions, not from input.
                db.session.execute(text(f'ALTER TABLE "{table.name}" ADD COLUMN "{column.name}" {kind}'))
                logging.getLogger(__name__).info('Added column %s.%s', table.name, column.name)
    db.session.commit()


def _write_initial_password(password):
    path = initial_password_path()
    if os.path.lexists(path):
        os.unlink(path)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, stat.S_IRUSR | stat.S_IWUSR)
    with os.fdopen(fd, 'w', encoding='utf-8') as f:
        f.write(password + '\n')


def _new_password():
    return f'Vp1!{secrets.token_urlsafe(18)}'


def _ensure_admin(logger):
    """Create the first administrator with a random one-time password."""
    admins = User.query.filter_by(role='admin').all()
    if not admins:
        password = _new_password()
        name = 'admin' if not User.query.filter_by(username='admin').first() else f'admin-{secrets.token_hex(3)}'
        admin = User(username=name, password_hash=User.hash_password(password),
                     is_first_login=True, account_status='active', role='admin')
        db.session.add(admin)
        db.session.flush()
        db.session.add(UserPreferences(user_id=admin.id))
        _write_initial_password(password)
        db.session.commit()
        logger.warning('Created administrator "%s". One-time password: see %s', name, initial_password_path())
        return
    for admin in admins:
        if admin.check_password(_PUBLISHED_PASSWORD):
            from auth.utils import end_all_sessions
            password = _new_password()
            admin.password_hash = User.hash_password(password)
            admin.is_first_login = True
            _write_initial_password(password)
            db.session.commit()
            end_all_sessions(admin.id)
            logger.warning('Administrator "%s" still used the published default password. It was replaced; '
                           'the new one-time password is in %s', admin.username, initial_password_path())


def _register_errors(app):
    def failure(message, status):
        return jsonify({'status': 'error', 'error': message, 'message': message}), status

    @app.errorhandler(InputError)
    def bad_input(e):
        return failure(str(e), 400)

    @app.errorhandler(FPError)
    def bad_transition(e):
        return failure(str(e), e.status)

    @app.errorhandler(HTTPException)
    def http_error(e):
        if request.path.startswith(('/api/', '/github/')) or request.is_json:
            return failure(e.description or e.name, e.code or 500)
        return e

    @app.errorhandler(Exception)
    def unexpected(e):
        db.session.rollback()
        app.logger.exception('Unhandled error on %s %s', request.method, request.path)
        return failure('Internal error', 500)


def create_app(config=None):
    """Build the application. Call once per process: this also runs startup tasks."""
    os.umask(0o077)
    env_config.harden_permissions()
    _configure_logging()

    app = Flask(__name__, template_folder='../templates', static_folder='../static')
    app.session_interface = _SessionInterface()
    app.config.update(
        SECRET_KEY=_secret_key(),
        SQLALCHEMY_DATABASE_URI=f'sqlite:///{paths.DB_PATH}',
        SQLALCHEMY_ENGINE_OPTIONS={'connect_args': {'timeout': 30}},
        PERMANENT_SESSION_LIFETIME=SESSION_LIFETIME,
        SESSION_COOKIE_NAME='vp_session',
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE='Lax',
        SESSION_COOKIE_SECURE=env_config.get_bool('SESSION_COOKIE_SECURE'),
        MAX_CONTENT_LENGTH=25 * 1024 * 1024,
    )
    hosts = [h.strip() for h in env_config.get_setting('ALLOWED_HOSTS').split(',') if h.strip()]
    if hosts:
        app.config['TRUSTED_HOSTS'] = hosts
    app.config.update(config or {})

    proxies = env_config.get_int('TRUSTED_PROXY_COUNT', 0, 0, 5)
    if proxies:
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=proxies, x_proto=proxies, x_host=proxies)

    db.init_app(app)

    from app.auth_routes import auth_bp
    from app.feature_routes import features_bp
    from app.fp_routes import fp_bp
    from app.routes import bp
    from app.user_routes import users_bp
    from app.vulnerability_routes import vulnerabilities_bp
    init_access_control(app)
    for blueprint in (bp, auth_bp, users_bp, fp_bp, vulnerabilities_bp, features_bp):
        app.register_blueprint(blueprint)
    _register_errors(app)

    @app.context_processor
    def template_globals():
        return {'company_name': company_name(), 'company_initials': company_initials(),
                'csrf_token': csrf_token, 'current_year': datetime.now().year}

    @app.after_request
    def security_headers(response):
        headers = response.headers
        headers['Content-Security-Policy'] = CONTENT_SECURITY_POLICY
        headers['X-Frame-Options'] = 'DENY'
        headers['X-Content-Type-Options'] = 'nosniff'
        headers['Referrer-Policy'] = 'same-origin'
        headers['Cross-Origin-Opener-Policy'] = 'same-origin'
        headers['Cross-Origin-Resource-Policy'] = 'same-origin'
        headers['Permissions-Policy'] = 'geolocation=(), microphone=(), camera=()'
        if request.is_secure:
            headers['Strict-Transport-Security'] = 'max-age=31536000'
        if request.endpoint != 'static':
            headers['Cache-Control'] = 'no-store'
        return response

    with app.app_context():
        @event.listens_for(db.engine, 'connect')
        def sqlite_pragmas(connection, _):
            connection.execute('PRAGMA journal_mode=WAL')

        from modules.access import migrate_existing_users
        from modules.control_apis import recover_after_restart
        from modules.settings import migrate_legacy_settings
        from modules.vulnerabilities import import_stored_scans
        ensure_encryption_key()
        db.create_all()
        _add_missing_columns()
        _ensure_admin(app.logger)
        migrate_legacy_settings()
        migrate_existing_users()
        recover_after_restart()
        import_stored_scans()
        if os.path.exists(paths.DB_PATH):
            os.chmod(paths.DB_PATH, 0o600)
    app.logger.info('%s security dashboard ready', company_name())
    return app
