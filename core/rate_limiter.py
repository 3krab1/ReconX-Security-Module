"""
Simple in-memory rate limiting: fixed-size sliding window per key.

Good enough for a single-process demo. Once this runs behind more
than one uvicorn worker (or more than one machine), these counters
stop seeing each other's requests — swap this for Redis at that
point (same interface, just backed by INCR + EXPIRE instead of a
Python list).
"""

import time
from collections import defaultdict

_HISTORY: dict[str, list[float]] = defaultdict(list)


class RateLimitExceededError(Exception):
    def __init__(self, key: str, retry_after: float):
        self.key = key
        self.retry_after = retry_after
        super().__init__(f"rate limit exceeded for '{key}' — retry after {retry_after:.0f}s")


def check_rate_limit(key: str, max_requests: int, window_seconds: float) -> None:
    """
    Raise RateLimitExceededError if `key` has already made
    `max_requests` or more calls within the last `window_seconds`.
    Call this BEFORE doing the actual work, not after.
    """
    now = time.monotonic()
    history = _HISTORY[key]

    cutoff = now - window_seconds
    while history and history[0] < cutoff:
        history.pop(0)

    if len(history) >= max_requests:
        retry_after = window_seconds - (now - history[0])
        raise RateLimitExceededError(key, retry_after)

    history.append(now)
