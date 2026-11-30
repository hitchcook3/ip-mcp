"""Composition layer: the three intelligence dossiers the MCP tools expose."""

import asyncio

from . import blocklists, sources
from .cache import cache as ttl


async def enrich_ip_network(ip: str) -> dict:
    """Who owns and routes this IP: Cymru + RDAP + RIPEstat."""

    async def cymru() -> dict:
        result = await ttl.call(f"cymru:{ip}", lambda: sources.cymru.lookup(ip))
        return {"cymru": result}

    async def rdap() -> dict:
        result = await ttl.call(f"rdap:{ip}", lambda: sources.rdap.lookup(ip))
        return {"rdap": result}

    async def ripestat() -> dict:
        result = await ttl.call(f"ripestat:{ip}", lambda: sources.ripestat.lookup(ip))
        return {"ripestat": result}

    cymru_res, rdap_res, ripe_res = await asyncio.gather(cymru(), rdap(), ripestat())
    return {"ip": ip, **cymru_res, **rdap_res, **ripe_res}


async def check_ip_reputation(ip: str) -> dict:
    """Behavioral flags: cached blocklists + live Spamhaus ZEN DNSBL."""
    await blocklists.store.ensure_loaded()
    b = blocklists.store
    local_hits = b.lookup(ip)
    spamhaus = await ttl.call(f"zen:{ip}", lambda: sources.spamhaus_dnsbl.lookup(ip))

    return {
        "ip": ip,
        "is_tor_exit": b.any_list(ip, blocklists.TOR_LISTS),
        "is_proxy": b.any_list(ip, blocklists.PROXY_LISTS),
        "is_anonymous": b.any_list(ip, blocklists.TOR_LISTS | blocklists.PROXY_LISTS),
        "is_drop_listed": b.any_list(ip, blocklists.DROP_LISTS),
        "is_blocklisted": b.any_list(ip, blocklists.BLOCK_LISTS),
        "spamhaus_zen": spamhaus,
        "matched_lists": local_hits or None,
    }


async def get_ip_exposure(ip: str) -> dict:
    """What this IP exposes: Shodan InternetDB + reverse DNS + Tor Onionoo."""

    async def internetdb() -> dict:
        result = await ttl.call(f"internetdb:{ip}", lambda: sources.shodan_internetdb.lookup(ip))
        return {"internetdb": result}

    async def ptr() -> dict:
        result = await ttl.call(f"ptr:{ip}", lambda: sources.ptr.lookup(ip))
        return {"ptr": result}

    async def onionoo() -> dict:
        result = await ttl.call(f"onionoo:{ip}", lambda: sources.onionoo.lookup(ip))
        return {"tor_relay": result}

    internetdb_res, ptr_res, onionoo_res = await asyncio.gather(internetdb(), ptr(), onionoo())
    return {"ip": ip, **internetdb_res, **ptr_res, **onionoo_res}


async def investigate_ip_full(ip: str) -> dict:
    """All three dossiers concurrently — a complete intelligence report."""

    async def safe(coro) -> dict:
        try:
            return await coro
        except Exception as exc:
            return {"error": f"{type(exc).__name__}: {exc}"}

    enrich, reputation, exposure = await asyncio.gather(
        safe(enrich_ip_network(ip)),
        safe(check_ip_reputation(ip)),
        safe(get_ip_exposure(ip)),
    )
    return {
        "ip": ip,
        "network": enrich,
        "reputation": reputation,
        "exposure": exposure,
    }
