import asyncio
import time

from ip_intel_mcp.cache import TTLCache


async def test_ttl_cache_expiry():
    c = TTLCache(ttl=0.05)
    calls = 0

    async def fn():
        nonlocal calls
        calls += 1
        return "value"

    assert await c.call("k", fn) == "value"
    assert await c.call("k", fn) == "value"
    assert calls == 1
    time.sleep(0.06)
    assert c.get("k") is None


async def test_single_flight():
    c = TTLCache(ttl=10)

    async def slow():
        await asyncio.sleep(0.05)
        return 42

    results = await asyncio.gather(*(c.call("k", slow) for _ in range(5)))
    assert results == [42] * 5


async def test_eviction_at_maxsize():
    c = TTLCache(ttl=10, maxsize=2)
    for i in range(5):
        c.set(f"k{i}", i)
    assert c.get("k4") == 4
    assert c.get("k0") is None
