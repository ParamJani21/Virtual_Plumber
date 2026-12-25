"""Company branding, driven entirely by COMPANY_NAME in .env."""

import unicodedata

from modules.env_config import env_config

DEFAULT_COMPANY = 'Virtual Plumber'
MAX_LENGTH = 60


def company_name() -> str:
    """The organisation name shown across the UI, reports and PR comments."""
    raw = env_config.get_setting('COMPANY_NAME')
    clean = ''.join(c for c in raw if unicodedata.category(c)[0] != 'C')
    return ' '.join(clean.split())[:MAX_LENGTH].strip() or DEFAULT_COMPANY


def company_initials() -> str:
    words = [w for w in company_name().split() if w[0].isalnum()]
    if not words:
        return 'S'
    if len(words) == 1:
        return words[0][:2].upper()
    return (words[0][0] + words[1][0]).upper()


def markdown_safe(text: str) -> str:
    """Escape text for use inside GitHub markdown."""
    return ''.join('\\' + c if c in '\\`*_{}[]()<>#+-!|@~' else c for c in text)
