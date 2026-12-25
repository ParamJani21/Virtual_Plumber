"""
Encryption of credentials stored in the database (Fernet: AES-CBC + HMAC).

ENCRYPTION_KEY is generated on first use and kept in .env. Earlier versions
derived the key from FLASK_SECRET_KEY, or from a constant published in the
source code when that variable was not exported. Those keys are only ever used
here to read old values so they can be re-encrypted.
"""

import base64
import hashlib
import threading

from cryptography.fernet import Fernet, InvalidToken

from modules.env_config import env_config

_LEGACY_DEFAULT_SECRET = 'dev-secret-key-change-in-production'
_lock = threading.Lock()


class CredentialError(Exception):
    """A stored credential could not be encrypted or decrypted."""


def _derive(secret):
    return Fernet(base64.urlsafe_b64encode(hashlib.sha256(secret.encode()).digest()))


def ensure_encryption_key():
    """Return the key, generating it on first use."""
    with _lock:
        key = env_config.get_setting('ENCRYPTION_KEY')
        if not key:
            key = Fernet.generate_key().decode()
            env_config.save_setting('ENCRYPTION_KEY', key)
        return key


def _primary():
    try:
        return Fernet(ensure_encryption_key().encode())
    except (ValueError, TypeError) as e:
        raise CredentialError('ENCRYPTION_KEY in .env is not a valid Fernet key') from e


def encrypt_credential(plaintext):
    """Encrypt a secret for database storage."""
    return _primary().encrypt(plaintext.encode()).decode() if plaintext else None


def decrypt_credential(encrypted_data):
    """Decrypt a secret written with the current key."""
    if not encrypted_data:
        return None
    try:
        return _primary().decrypt(encrypted_data.encode()).decode()
    except InvalidToken as e:
        raise CredentialError('Stored credential cannot be decrypted with ENCRYPTION_KEY') from e


def decrypt_legacy_credential(encrypted_data):
    """Decrypt a secret written by an earlier version (migration only)."""
    if not encrypted_data:
        return None
    candidates = [_primary()]
    flask_secret = env_config.get_setting('FLASK_SECRET_KEY')
    if flask_secret:
        candidates.append(_derive(flask_secret))
    candidates.append(_derive(_LEGACY_DEFAULT_SECRET))
    for cipher in candidates:
        try:
            return cipher.decrypt(encrypted_data.encode()).decode()
        except InvalidToken:
            continue
    raise CredentialError('Stored credential cannot be decrypted with any known key')
