"""Tiny TTL cache with single-flight: concurrent calls for the same key share
one underlying coroutine instead of hammering upstream sources."""

import asyncio
import time
from typing import Any, Awaitable, Callable

from . import config


class TTLCache:
    def __init__(self, ttl: float = config._CACHE_TTL_SECONDS, maxsize: int = 4096):
        self.ttl = ttl
        self.maxsize = maxsize
        self._data: dict[str, tuple[float, Any]] = {}
        self._locks: dict[str, asyncio.Lock] = {}
        self._guard = asyncio.Lock()

    def get(self, key: str) -> Any | None:
        hit = self._data.get(key)
        if hit and hit[0] > time.monotonic():
            return hit[1]
        self._data.pop(key, None)
        return None

    def set(self, key: str, value: Any) -> None:
        if len(self._data) >= self.maxsize:
            oldest = min(self._data, key=lambda k: self._data[k][0])
            self._data.pop(oldest, None)
        self._data[key] = (time.monotonic() + self.ttl, value)

    async def call(self, key: str, fn: Callable[[], Awaitable[Any]]) -> Any:
        cached = self.get(key)
        if cached is not None:
            return cached
        async with self._guard:
            lock = self._locks.setdefault(key, asyncio.Lock())
        async with lock:
            cached = self.get(key)
            if cached is not None:
                return cached
            value = await fn()
            self.set(key, value)
            return value


cache = TTLCache()
