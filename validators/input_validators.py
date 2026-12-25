# validators/input_validators.py
"""
Input validation and sanitization functions
"""

import re


def validate_username(username):
    """
    Validate username format
    
    Args:
        username: Username to validate
    
    Returns:
        Tuple of (is_valid: bool, error_message: str or None)
    """
    if not isinstance(username, str):
        return False, "Username must be string"
    
    username = username.strip()
    
    if len(username) < 4:
        return False, "Username must be at least 4 characters"
    
    if len(username) > 20:
        return False, "Username must not exceed 20 characters"
    
    # Only alphanumeric, underscore, hyphen
    if not re.fullmatch(r'[a-zA-Z0-9_-]+', username):
        return False, "Username can only contain letters, numbers, underscore, and hyphen"
    
    # Cannot start with numbers
    if username[0].isdigit():
        return False, "Username cannot start with a number"
    
    return True, None


def validate_email(email):
    """
    Validate email format
    
    Args:
        email: Email to validate
    
    Returns:
        Tuple of (is_valid: bool, error_message: str or None)
    """
    if not isinstance(email, str):
        return False, "Email must be string"
    
    email = email.strip()
    
    if len(email) < 5 or len(email) > 255:
        return False, "Email length invalid"
    
    # Basic email regex
    pattern = r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}'
    
    if not re.fullmatch(pattern, email):
        return False, "Invalid email format"
    
    return True, None


def validate_password(password):
    """
    Validate password field format (basic check)
    
    Args:
        password: Password to validate
    
    Returns:
        Tuple of (is_valid: bool, error_message: str or None)
    """
    if not isinstance(password, str):
        return False, "Password must be string"
    
    if len(password) < 1:
        return False, "Password cannot be empty"
    
    if len(password) > 512:
        return False, "Password is too long"
    
    return True, None


def validate_password_strength(password, username=None, old_passwords=None):
    """
    Validate password strength requirements
    
    Requirements:
    - Minimum 12 characters
    - At least 1 UPPERCASE letter
    - At least 1 lowercase letter
    - At least 1 number
    - At least 1 special character
    - NOT username
    - NOT in password history
    
    Args:
        password: Password to validate
        username: Username to check against (optional)
        old_passwords: List of old password hashes to check against (optional)
    
    Returns:
        Tuple of (is_valid: bool, error_message: str or None)
    """
    import bcrypt
    
    if not isinstance(password, str):
        return False, "Password must be string"
    
    errors = []
    
    # Length
    if len(password) < 12:
        errors.append("Password must be at least 12 characters")
    
    if len(password.encode('utf-8')) > 72:
        errors.append("Password is too long (max 72 bytes)")
    
    # Uppercase
    if not any(c.isupper() for c in password):
        errors.append("Password must contain at least one UPPERCASE letter")
    
    # Lowercase
    if not any(c.islower() for c in password):
        errors.append("Password must contain at least one lowercase letter")
    
    # Numbers
    if not any(c.isdigit() for c in password):
        errors.append("Password must contain at least one number")
    
    # Special chars
    if all(c.isalnum() or c.isspace() for c in password):
        errors.append("Password must contain at least one special character")
    
    # Not username
    if username and username.lower() in password.lower():
        errors.append("Password cannot contain username")
    
    # Not in history
    if old_passwords:
        for old_hash in old_passwords:
            try:
                if isinstance(old_hash, str) and bcrypt.checkpw(password.encode('utf-8')[:72], old_hash.encode('utf-8')):
                    errors.append("Password cannot be same as last 5 passwords used")
                    break
            except Exception:
                # Skip invalid hashes in history
                pass
    
    if errors:
        return False, " | ".join(errors)
    
    return True, None


# GitHub owner and repository names. Neither can contain a slash, and "." or
# ".." are rejected so a name can never change the meaning of a path or URL.
_OWNER_RE = re.compile(r'[A-Za-z0-9](?:[A-Za-z0-9_-]{0,98})')
_REPO_RE = re.compile(r'[A-Za-z0-9._-]{1,100}')
_SCAN_ID_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9_-]{0,99}')
_SHA_RE = re.compile(r'[0-9a-f]{40}(?:[0-9a-f]{24})?')
SCAN_TYPES = ('sats', 'sbom', 'secret', 'config', 'snyk')


def is_valid_owner(value):
    return isinstance(value, str) and bool(_OWNER_RE.fullmatch(value))


def is_valid_repo(value):
    return isinstance(value, str) and bool(_REPO_RE.fullmatch(value)) and value not in ('.', '..')


def is_valid_scan_id(value):
    return isinstance(value, str) and bool(_SCAN_ID_RE.fullmatch(value))


def is_valid_sha(value):
    return isinstance(value, str) and bool(_SHA_RE.fullmatch(value))


def is_valid_branch(value):
    """Follows the git check-ref-format rules, and refuses option-like names."""
    if not isinstance(value, str) or not 1 <= len(value) <= 255:
        return False
    if value.startswith(('-', '/', '.')) or value.endswith(('/', '.', '.lock')) or value == '@':
        return False
    if any(token in value for token in ('..', '//', '@{', '/.', '.lock/')):
        return False
    return not any(ord(c) < 33 or ord(c) == 127 or c in ' ~^:?*[\\' for c in value)


class InputError(ValueError):
    """Invalid client input; the message is safe to show to the user."""


def require_object(data):
    if not isinstance(data, dict):
        raise InputError('Request body must be a JSON object')
    return data


def text_field(data, name, max_length, required=False, multiline=False):
    """Read a string field, rejecting wrong types and control characters."""
    value = data.get(name)
    if value is None:
        value = ''
    if not isinstance(value, str):
        raise InputError(f'{name} must be text')
    value = value.strip()
    if required and not value:
        raise InputError(f'{name} is required')
    if len(value) > max_length:
        raise InputError(f'{name} must be at most {max_length} characters')
    allowed = '\r\n\t' if multiline else ''
    if any((ord(c) < 32 or ord(c) == 127) and c not in allowed for c in value):
        raise InputError(f'{name} contains invalid characters')
    return value


def bool_field(data, name):
    value = data.get(name)
    if not isinstance(value, bool):
        raise InputError(f'{name} must be true or false')
    return value


def scan_types_field(data):
    value = data.get('scan_types', ['sats', 'sbom', 'secret'])
    if not isinstance(value, list) or not value or any(v not in SCAN_TYPES for v in value):
        raise InputError('scan_types must list one or more of: ' + ', '.join(SCAN_TYPES))
    return [t for t in SCAN_TYPES if t in value]
