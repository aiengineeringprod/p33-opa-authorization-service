"""Local TTL decision cache in front of OPA.

The key is a SHA-256 of the canonical input document. The cache holds only what OPA returned for that input,
never the caller's purpose text. Entries expire after the TTL, so a policy change takes effect within one TTL.
"""

import hashlib
import json
import time
from collections import OrderedDict
from collections.abc import Callable
from typing import Any

from .telemetry import cache_lookups


def canonical_digest(document: Any) -> str:
    encoded = json.dumps(document, sort_keys=True, separators=(",", ":"), default=str).encode()
    return hashlib.sha256(encoded).hexdigest()


class DecisionCache:
    def __init__(self, ttl_seconds: float, max_entries: int, clock: Callable[[], float] = time.monotonic):
        self._ttl = ttl_seconds
        self._max = max_entries
        self._clock = clock
        self._entries: OrderedDict[str, tuple[float, dict[str, Any]]] = OrderedDict()
        self.hits = 0
        self.misses = 0

    def get(self, key: str) -> dict[str, Any] | None:
        entry = self._entries.get(key)
        if entry is None:
            self.misses += 1
            cache_lookups.labels(result="miss").inc()
            return None
        expires_at, value = entry
        if self._clock() >= expires_at:
            self._entries.pop(key, None)
            self.misses += 1
            cache_lookups.labels(result="expired").inc()
            return None
        self._entries.move_to_end(key)
        self.hits += 1
        cache_lookups.labels(result="hit").inc()
        return value

    def set(self, key: str, value: dict[str, Any]) -> None:
        self._entries[key] = (self._clock() + self._ttl, value)
        self._entries.move_to_end(key)
        while len(self._entries) > self._max:
            self._entries.popitem(last=False)

    def clear(self) -> None:
        self._entries.clear()

    def stats(self) -> dict[str, Any]:
        return {
            "ttl_seconds": self._ttl,
            "max_entries": self._max,
            "size": len(self._entries),
            "hits": self.hits,
            "misses": self.misses,
        }

    def __len__(self) -> int:
        return len(self._entries)
