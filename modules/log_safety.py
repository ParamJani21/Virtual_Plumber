"""Log formatting that cannot be forged and does not leak credentials."""

import logging
import re

_REDACTIONS = [
    (re.compile(r'-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(-----END [A-Z ]*PRIVATE KEY-----|$)', re.S),
     '[REDACTED PRIVATE KEY]'),
    (re.compile(r'\b(gh[pousr]_|github_pat_)[A-Za-z0-9_.\-]{10,}'), r'\1[REDACTED]'),
    (re.compile(r'(x-access-token:)[^@\s]+'), r'\1[REDACTED]'),
    (re.compile(r'(?i)(authorization["\']?\s*[:=]\s*["\']?(?:bearer|token|basic)\s+)[^\s"\']+'), r'\1[REDACTED]'),
    (re.compile(r'\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]*'), '[REDACTED JWT]'),
]


def redact(text: str) -> str:
    for pattern, replacement in _REDACTIONS:
        text = pattern.sub(replacement, text)
    return text


class SafeFormatter(logging.Formatter):
    """Redacts secrets, and keeps every record's message on one line."""

    def formatMessage(self, record):
        message = record.message
        record.message = ''.join(
            c if c.isprintable() else c.encode('unicode_escape').decode('ascii')
            for c in message)
        try:
            return super().formatMessage(record)
        finally:
            record.message = message

    def format(self, record):
        return redact(super().format(record))
