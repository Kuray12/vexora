"""Fixed-window rate limiter.

Redis-backed in deployed environments (shared across API workers). An
in-memory backend exists for development and tests only; ``Settings`` refuses
to start staging/production without Redis.
"""

from __future__ import annotations

import time
from typing import Protocol

from redis.asyncio import Redis


class RateLimiter(Protocol):
    async def hit(self, key: str, limit: int, window_seconds: int) -> bool:
        """Record one hit. Return True if still within the limit."""
        ...

    async def reset(self, key: str) -> None: ...

    async def ping(self) -> bool: ...


class RedisRateLimiter:
    def __init__(self, client: Redis) -> None:
        self._r = client

    async def hit(self, key: str, limit: int, window_seconds: int) -> bool:
        bucket = f"vexora:rl:{key}:{int(time.time() // window_seconds)}"
        async with self._r.pipeline(transaction=True) as pipe:
            pipe.incr(bucket)
            pipe.expire(bucket, window_seconds)
            count, _ = await pipe.execute()
        return int(count) <= limit

    async def reset(self, key: str) -> None:
        # Buckets expire on their own; deleting the current one is enough.
        keys = [k async for k in self._r.scan_iter(f"vexora:rl:{key}:*")]
        if keys:
            await self._r.delete(*keys)

    async def ping(self) -> bool:
        try:
            return bool(await self._r.ping())
        except Exception:
            return False


class MemoryRateLimiter:
    def __init__(self) -> None:
        self._buckets: dict[str, int] = {}

    async def hit(self, key: str, limit: int, window_seconds: int) -> bool:
        bucket = f"{key}:{int(time.time() // window_seconds)}"
        self._buckets[bucket] = self._buckets.get(bucket, 0) + 1
        return self._buckets[bucket] <= limit

    async def reset(self, key: str) -> None:
        for k in [k for k in self._buckets if k.startswith(f"{key}:")]:
            del self._buckets[k]

    async def ping(self) -> bool:
        return True
