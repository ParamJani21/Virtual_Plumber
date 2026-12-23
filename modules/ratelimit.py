"""Small in-process sliding-window rate limiter.

The app runs as one process (see run.py), so no shared store is needed.
"""

import threading
import time
from collections import deque


class RateLimiter:
    def __init__(self, limit: int, window_seconds: int, max_keys: int = 10000):
        self.limit = limit
        self.window = window_seconds
        self.max_keys = max_keys
        self._hits = {}
        self._lock = threading.Lock()

    def _live(self, key, now):
        hits = self._hits.get(key)
        if hits is None:
            return None
        while hits and hits[0] <= now - self.window:
            hits.popleft()
        if not hits:
            del self._hits[key]
            return None
        return hits

    def blocked(self, key) -> bool:
        with self._lock:
            hits = self._live(key, time.monotonic())
            return bool(hits) and len(hits) >= self.limit

    def hit(self, key) -> bool:
        """Record an attempt. Returns False when the limit is exceeded."""
        with self._lock:
            now = time.monotonic()
            hits = self._live(key, now)
            if hits is None:
                if len(self._hits) >= self.max_keys:
                    for stale in list(self._hits):
                        self._live(stale, now)
                    if len(self._hits) >= self.max_keys:
                        self._hits.pop(next(iter(self._hits)))
                hits = self._hits[key] = deque()
            if len(hits) >= self.limit:
                return False
            hits.append(now)
            return True

    def reset(self, key=None) -> None:
        with self._lock:
            if key is None:
                self._hits.clear()
            else:
                self._hits.pop(key, None)
