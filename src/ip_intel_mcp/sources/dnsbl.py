"""Generic DNSBL queries over plain DNS, run concurrently per zone.

Spamhaus ZEN requires a resolver Spamhaus accepts (not 8.8.8.8/1.1.1.1);
UCEPROTECT and Barracuda apply similar resolver policies — failures are
reported per zone instead of breaking the whole lookup.
"""

import asyncio

from .. import net

_ZEN_CODES = {
    "127.0.0.2": "SBL",
    "127.0.0.3": "SBL (CSS)",
    "127.0.0.4": "XBL (CBL)",
    "127.0.0.9": "SBL (spamdrop)",
    "127.0.0.10": "PBL (ISP unallocated)",
    "127.0.0.11": "PBL (end-user)",
}

# 127.255.255.x: returned instead of a result, e.g. from a blocked resolver.
_ZEN_ERRORS = {
    "127.255.255.252": "excessive queries",
    "127.255.255.254": "blocked resolver",
    "127.255.255.255": "query refused",
}

ZONES = {
    "spamhaus_zen": ("zen.spamhaus.org", _ZEN_CODES, _ZEN_ERRORS),
    "spamcop": ("bl.spamcop.net", {}, {}),
    "uceprotect_level1": ("dnsbl-1.uceprotect.net", {}, {}),
    "barracuda": ("b.barracudacentral.org", {}, {}),
}

_DEFAULT_CODE = "listed"


async def _lookup_zone(ip: str, zone_host: str, codes: dict, errors: dict) -> dict:
    try:
        answers = await net.resolve(net.reverse_name(ip, "." + zone_host), "A")
    except (TimeoutError, RuntimeError) as exc:
        return {"listed": None, "error": f"{zone_host}: {exc}"}

    refusals = [errors[a] for a in answers if a in errors]
    if refusals:
        return {"listed": None, "error": f"{zone_host}: {', '.join(refusals)}"}
    listed = [codes.get(a, _DEFAULT_CODE) for a in answers if a.startswith("127.")]
    return {"listed": listed, "error": None}


async def lookup(ip: str) -> dict:
    async def one(name: str):
        zone_host, codes, errors = ZONES[name]
        return name, await _lookup_zone(ip, zone_host, codes, errors)

    pairs = await asyncio.gather(*(one(name) for name in ZONES), return_exceptions=True)
    return {
        name: (result if isinstance(result, dict) else {"listed": None, "error": str(result)})
        for name, result in pairs
    }
