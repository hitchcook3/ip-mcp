"""Composition layer: the three intelligence dossiers the MCP tools expose."""

import asyncio

from . import blocklists, sources
from .cache import cache as ttl
from .sources import dnsbl


async def enrich_ip_network(ip: str) -> dict:
    """Who owns and routes this IP: Cymru + RDAP + RIPEstat (overview,
    geolocation, abuse contact)."""

    async def cached(source, key, label):
        return {label: await ttl.call(key, lambda: source(ip))}

    network, rdap_res, overview, geoloc, abuse = await asyncio.gather(
        cached(sources.cymru.lookup, f"cymru:{ip}", "cymru"),
        cached(sources.rdap.lookup, f"rdap:{ip}", "rdap"),
        cached(sources.ripestat.lookup, f"ripestat:{ip}", "ripestat"),
        cached(sources.ripestat.geoloc, f"ripestat-geo:{ip}", "geolocation"),
        cached(sources.ripestat.abuse_contact, f"ripestat-abuse:{ip}", "abuse"),
    )
    return {"ip": ip, **network, **rdap_res, **overview, **geoloc, **abuse}


async def check_ip_reputation(ip: str) -> dict:
    """Behavioral flags: cached blocklists (incl. bogon short-circuit) plus
    live multi-zone DNSBL queries."""
    await blocklists.store.ensure_loaded()
    b = blocklists.store
    local_hits = b.lookup(ip)

    if b.is_bogon(ip):
        return {
            "ip": ip,
            "is_bogon": True,
            "is_tor_exit": False,
            "is_proxy": False,
            "is_anonymous": False,
            "is_drop_listed": False,
            "is_blocklisted": False,
            "is_botnet_c2": False,
            "is_compromised": False,
            "is_attacker": False,
            "is_spam_source": False,
            "dnsbl": {"note": "skipped: special-purpose/bogon address is not routable"},
            "matched_lists": local_hits,
        }

    zones = await ttl.call(f"dnsbl:{ip}", lambda: dnsbl.lookup(ip))
    return {
        "ip": ip,
        "is_bogon": False,
        "is_tor_exit": b.any_list(ip, blocklists.TOR_LISTS),
        "is_proxy": b.any_list(ip, blocklists.PROXY_LISTS),
        "is_anonymous": b.any_list(ip, blocklists.TOR_LISTS | blocklists.PROXY_LISTS),
        "is_drop_listed": b.any_list(ip, blocklists.DROP_LISTS),
        "is_blocklisted": b.any_list(ip, blocklists.BLOCK_LISTS),
        "is_botnet_c2": b.any_list(ip, blocklists.C2_LISTS),
        "is_compromised": b.any_list(ip, blocklists.COMPROMISED_LISTS),
        "is_attacker": b.any_list(ip, blocklists.ATTACKER_LISTS),
        "is_spam_source": b.any_list(ip, blocklists.SPAM_LISTS),
        "dnsbl": zones,
        "matched_lists": local_hits or None,
    }


async def get_ip_exposure(ip: str) -> dict:
    """What this IP exposes: Shodan InternetDB + FCrDNS + Tor Onionoo."""

    async def cached(source, key, label):
        return {label: await ttl.call(key, lambda: source(ip))}

    internetdb, ptr, tor = await asyncio.gather(
        cached(sources.shodan_internetdb.lookup, f"internetdb:{ip}", "internetdb"),
        cached(sources.ptr.lookup, f"ptr:{ip}", "fcrdns"),
        cached(sources.onionoo.lookup, f"onionoo:{ip}", "tor_relay"),
    )
    return {"ip": ip, **internetdb, **ptr, **tor}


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
