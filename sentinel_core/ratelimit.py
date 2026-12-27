"""Thread-safe token-bucket rate limiter & runaway recursion circuit breaker."""

from __future__ import annotations

import threading
import time
from typing import Dict, Tuple


class TokenBucketLimiter:
    """Per-agent/server token-bucket rate limiter to prevent resource abuse & runaway loops."""

    def __init__(self, rate_per_sec: float = 10.0, burst: int = 20) -> None:
        self.rate_per_sec = float(rate_per_sec)
        self.burst = float(burst)
        self._lock = threading.Lock()
        self._buckets: Dict[str, Tuple[float, float]] = {}  # key -> (tokens, last_ts)

    def allow(self, key: str, cost: float = 1.0, now: float | None = None) -> Tuple[bool, float]:
        """Returns (allowed, retry_after_seconds)."""
        ts = now if now is not None else time.monotonic()
        with self._lock:
            tokens, last_ts = self._buckets.get(key, (self.burst, ts))
            elapsed = max(0.0, ts - last_ts)
            tokens = min(self.burst, tokens + elapsed * self.rate_per_sec)
            if tokens >= cost:
                self._buckets[key] = (tokens - cost, ts)
                return True, 0.0
            self._buckets[key] = (tokens, ts)
            deficit = cost - tokens
            retry_after = deficit / self.rate_per_sec if self.rate_per_sec > 0 else 1.0
            return False, round(retry_after, 3)


class KillSwitch:
    """Emergency global or per-agent/per-server containment switch."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._global_halted = False
        self._halted_entities: set[str] = set()

    def halt_all(self) -> None:
        with self._lock:
            self._global_halted = True

    def resume_all(self) -> None:
        with self._lock:
            self._global_halted = False

    def halt(self, entity_id: str) -> None:
        with self._lock:
            self._halted_entities.add(entity_id)

    def resume(self, entity_id: str) -> None:
        with self._lock:
            self._halted_entities.discard(entity_id)

    def is_halted(self, *entity_ids: str) -> bool:
        with self._lock:
            if self._global_halted:
                return True
            return any(e in self._halted_entities for e in entity_ids)
