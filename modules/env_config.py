"""
Environment configuration manager.

Reads and writes the .env file. Values are re-read whenever the file changes,
so editing .env (for example COMPANY_NAME) takes effect without a restart.
"""

import logging
import os
import re
import tempfile
import threading
from typing import Dict, Optional

from modules.paths import ENV_PATH

logger = logging.getLogger(__name__)

_KEY_RE = re.compile(r'^[A-Za-z_][A-Za-z0-9_]*$')
# Any control character except \n (which is escaped on write). A raw \r or
# similar would let a value start a new line and define other variables.
_FORBIDDEN_RE = re.compile(r'[\x00-\x09\x0b-\x1f\x7f\x85\u2028\u2029]')


class EnvConfigManager:
    """Manages the .env file."""

    def __init__(self, env_path: Optional[str] = None):
        self.env_path = env_path or ENV_PATH
        self._lock = threading.RLock()
        self._cache: Dict[str, str] = {}
        self._cache_key = None

    @staticmethod
    def _parse_value(raw: str) -> str:
        value = raw.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in '"\'':
            value = value[1:-1]
        return value.replace('\\n', '\n')

    @staticmethod
    def _parse_line(line: str):
        stripped = line.strip()
        if not stripped or stripped.startswith('#') or '=' not in stripped:
            return None
        key, value = stripped.split('=', 1)
        key = key.strip()
        if key.startswith('export '):
            key = key[7:].strip()
        return (key, value) if _KEY_RE.match(key) else None

    @staticmethod
    def _format(key: str, value: str) -> str:
        if not _KEY_RE.match(key):
            raise ValueError('Invalid setting name')
        value = str(value).replace('\r\n', '\n')
        if _FORBIDDEN_RE.search(value):
            raise ValueError(f'{key} contains control characters')
        escaped = value.replace('\n', '\\n')
        if re.search(r'[\s#"\']', escaped) or '\\n' in escaped:
            return f'{key}="{escaped}"\n'
        return f'{key}={escaped}\n'

    def read_env(self) -> Dict[str, str]:
        """Return the .env contents as a dictionary."""
        with self._lock:
            try:
                stat = os.stat(self.env_path)
            except FileNotFoundError:
                self._cache, self._cache_key = {}, None
                return {}
            key = (stat.st_mtime_ns, stat.st_size, stat.st_ino)
            if key != self._cache_key:
                values = {}
                with open(self.env_path, 'r', encoding='utf-8') as f:
                    for line in f:
                        parsed = self._parse_line(line)
                        if parsed:
                            values[parsed[0]] = self._parse_value(parsed[1])
                self._cache, self._cache_key = values, key
            return dict(self._cache)

    def update(self, changes: Dict[str, str]) -> None:
        """Set several values, keeping comments, order and other settings.

        The file is replaced atomically and is only readable by its owner.
        """
        rendered = {k: self._format(k, v) for k, v in changes.items()}
        with self._lock:
            lines = []
            if os.path.exists(self.env_path):
                with open(self.env_path, 'r', encoding='utf-8') as f:
                    lines = f.readlines()
            out, written = [], set()
            for line in lines:
                parsed = self._parse_line(line)
                if parsed and parsed[0] in rendered:
                    if parsed[0] not in written:
                        out.append(rendered[parsed[0]])
                        written.add(parsed[0])
                    continue
                out.append(line if line.endswith('\n') else line + '\n')
            out.extend(text for k, text in rendered.items() if k not in written)

            directory = os.path.dirname(self.env_path)
            os.makedirs(directory, exist_ok=True)
            fd, tmp_path = tempfile.mkstemp(prefix='.env.', dir=directory)
            try:
                with os.fdopen(fd, 'w', encoding='utf-8') as f:
                    f.writelines(out)
                os.replace(tmp_path, self.env_path)
            except BaseException:
                if os.path.exists(tmp_path):
                    os.unlink(tmp_path)
                raise
            self._cache_key = None

    def harden_permissions(self) -> None:
        """Restrict an existing .env to its owner."""
        try:
            if os.path.exists(self.env_path):
                os.chmod(self.env_path, 0o600)
        except OSError as e:
            logger.warning('Could not restrict permissions on .env: %s', e)

    def get_setting(self, key: str, default: str = '') -> str:
        """Value from .env, falling back to the process environment."""
        return self.read_env().get(key) or os.environ.get(key) or default

    def get_bool(self, key: str, default: bool = False) -> bool:
        value = self.get_setting(key)
        if not value:
            return default
        return value.strip().lower() in ('1', 'true', 'yes', 'on')

    def get_int(self, key: str, default: int, minimum: int, maximum: int) -> int:
        try:
            value = int(self.get_setting(key) or default)
        except ValueError:
            return default
        return max(minimum, min(maximum, value))

    def save_setting(self, key: str, value: str) -> None:
        self.update({key: value})


# Global instance
env_config = EnvConfigManager()
