"""
Application settings.

GitHub App credentials are encrypted in the database. The webhook secret and the
Snyk token stay in .env.
Secrets are write-only: nothing here returns one to a client.
"""

import logging
import re

from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey
from cryptography.hazmat.primitives.serialization import load_pem_private_key

from models.database import AppSetting, User, db
from modules.env_config import env_config
from utils.crypto_utils import (
    CredentialError, decrypt_credential, decrypt_legacy_credential, encrypt_credential,
)
from validators.input_validators import InputError

logger = logging.getLogger(__name__)

BLOCK_SEVERITIES = ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')
_APP_ID_RE = re.compile(r'[A-Za-z0-9.]{1,64}')
_TOKEN_RE = re.compile(r'[\x21-\x5b\x5d-\x7e]{1,512}')  # no backslash: .env uses it to escape


def _get(key, default=None):
    row = db.session.get(AppSetting, key)
    return default if row is None or row.value is None else row.value


def _set(key, value):
    row = db.session.get(AppSetting, key)
    if row is None:
        db.session.add(AppSetting(key=key, value=value))
    else:
        row.value = value


# ---------------------------------------------------------------- PR policy

def get_pr_policy():
    return {
        'pr_scan_enabled': _get('pr_scan_enabled', '1') == '1',
        'pr_block_enabled': _get('pr_block_enabled', '0') == '1',
        'pr_new_only': _get('pr_new_only', '1') == '1',
        'pr_block_severity': _get('pr_block_severity', 'HIGH'),
    }


def save_pr_policy(scan_enabled, block_enabled, severity, new_only=True):
    if severity not in BLOCK_SEVERITIES:
        raise InputError('Invalid severity threshold')
    _set('pr_scan_enabled', '1' if scan_enabled else '0')
    _set('pr_block_enabled', '1' if block_enabled else '0')
    _set('pr_block_severity', severity)
    _set('pr_new_only', '1' if new_only else '0')
    db.session.commit()


# -------------------------------------------------------------- Credentials

def _normalise_private_key(pem):
    pem = pem.replace('\\n', '\n').replace('\r\n', '\n').strip() + '\n'
    try:
        key = load_pem_private_key(pem.encode(), password=None)
    except (ValueError, TypeError) as e:
        raise InputError('The private key is not a valid PEM file') from e
    if not isinstance(key, RSAPrivateKey):
        raise InputError('The private key must be an RSA key, as issued by GitHub')
    return pem


def get_github_app_credentials():
    """(app_id, private_key) for server-side use, or (None, None)."""
    app_id = decrypt_credential(_get('github_app_id'))
    private_key = decrypt_credential(_get('github_private_key'))
    if app_id and private_key:
        return app_id, private_key
    app_id = env_config.get_setting('GITHUB_APP_ID')
    private_key = (env_config.get_setting('GITHUB_SECRET_KEY')
                   or env_config.get_setting('GITHUB_PRIVATE_KEY'))
    return (app_id, private_key) if app_id and private_key else (None, None)


def github_connected():
    try:
        return get_github_app_credentials() != (None, None)
    except CredentialError:
        return False


def get_webhook_secret():
    return env_config.get_setting('GITHUB_WEBHOOK_SECRET')


def save_github_settings(app_id='', app_name='', private_key='', webhook_secret='',
                         snyk_token=''):
    """Store the provided values. Empty values leave the current one as it is."""
    if app_id and not _APP_ID_RE.fullmatch(app_id):
        raise InputError('The GitHub App ID is not valid')
    for label, value in (('webhook secret', webhook_secret),
                         ('Snyk token', snyk_token)):
        if value and not _TOKEN_RE.fullmatch(value):
            raise InputError(f'The {label} contains invalid characters')
    if webhook_secret and len(webhook_secret) < 16:
        raise InputError('Use a webhook secret of at least 16 characters')
    if private_key:
        private_key = _normalise_private_key(private_key)

    current_id, current_key = get_github_app_credentials()
    changed = []
    if app_id and app_id != current_id:
        _set('github_app_slug', '')  # belonged to the other App
    if app_id or private_key:
        # Written as a pair so an ID is never combined with another app's key.
        new_id, new_key = app_id or current_id, private_key or current_key
        if new_id:
            _set('github_app_id', encrypt_credential(new_id))
        if new_key:
            _set('github_private_key', encrypt_credential(new_key))
        changed += [n for n, v in (('github_app_id', app_id), ('github_private_key', private_key)) if v]
    env_changes = {k: v for k, v in (
        ('GITHUB_APP_NAME', app_name),
        ('GITHUB_WEBHOOK_SECRET', webhook_secret),
        ('SNYK_TOKEN', snyk_token),
    ) if v}
    if env_changes:
        env_config.update(env_changes)
        changed += [k.lower() for k in env_changes]
    db.session.commit()

    from modules.repos import clear_caches
    clear_caches()
    return changed


def save_github_app_slug(slug):
    """The name of the App in addresses, for the link to choose repositories."""
    _set('github_app_slug', slug)
    db.session.commit()


def public_settings():
    """What the settings page needs. Secrets are reported as set / not set."""
    try:
        app_id, private_key = get_github_app_credentials()
        credential_error = None
    except CredentialError as e:
        logger.error('GitHub credentials unavailable: %s', e)
        app_id = private_key = None
        credential_error = 'Stored GitHub credentials cannot be decrypted. Enter them again.'
    return {
        **get_pr_policy(),
        'github_app_id': app_id or '',
        'github_app_slug': _get('github_app_slug') or '',
        'connected': bool(app_id and private_key),
        'github_app_name': env_config.get_setting('GITHUB_APP_NAME'),
        'private_key_set': bool(private_key),
        'webhook_secret_set': bool(get_webhook_secret()),
        'snyk_token_set': env_config.get_setting('SNYK_TOKEN') not in ('', 'skip'),
        'credential_error': credential_error,
    }


def migrate_legacy_settings():
    """Move settings that used to live on individual user rows.

    Only administrators' rows are considered: earlier versions let any user
    store credentials.
    """
    admins = User.query.filter_by(role='admin').order_by(User.id).all()
    if _get('pr_block_severity') is None and admins:
        first = admins[0]
        severity = first.pr_block_severity if first.pr_block_severity in BLOCK_SEVERITIES else 'HIGH'
        save_pr_policy(first.pr_scan_enabled is not False, bool(first.pr_block_enabled), severity)

    if _get('github_private_key') is None:
        for admin in admins:
            if not (admin.encrypted_github_app_id and admin.encrypted_github_key):
                continue
            try:
                app_id = decrypt_legacy_credential(admin.encrypted_github_app_id)
                key = decrypt_legacy_credential(admin.encrypted_github_key)
            except CredentialError as e:
                logger.warning('Skipping stored GitHub credentials of user %s: %s', admin.id, e)
                continue
            _set('github_app_id', encrypt_credential(app_id))
            _set('github_private_key', encrypt_credential(key))
            logger.info('Re-encrypted GitHub credentials with ENCRYPTION_KEY')
            break
    if _get('github_private_key') is not None:
        User.query.update({User.encrypted_github_app_id: None, User.encrypted_github_key: None})
    db.session.commit()
