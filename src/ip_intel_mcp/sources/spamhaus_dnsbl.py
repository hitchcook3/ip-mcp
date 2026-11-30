"""Spamhaus ZEN DNSBL over plain DNS: SBL (spam), XBL (exploits/botnets),
PBL (policy/residential). Requires a resolver Spamhaus accepts (not 8.8.8.8
or 1.1.1.1); set INTEL_DNS_SERVERS to a local recursive resolver if needed."""

from .. import net

_ZONE = ".zen.spamhaus.org"

_CODES = {
    "127.0.0.2": "SBL",
    "127.0.0.3": "SBL (CSS)",
    "127.0.0.4": "XBL (CBL)",
    "127.0.0.9": "SBL (spamdrop)",
    "127.0.0.10": "PBL (ISP unallocated)",
    "127.0.0.11": "PBL (end-user)",
}

# 127.255.255.x: Spamhaus returns these instead of a result, e.g. when the
# query comes from a blocked public resolver.
_ERROR_CODES = {
    "127.255.255.252": "excessive queries",
    "127.255.255.254": "blocked resolver",
    "127.255.255.255": "query refused",
}


async def lookup(ip: str) -> dict:
    try:
        answers = await net.resolve(net.reverse_name(ip, _ZONE), "A")
    except (TimeoutError, RuntimeError) as exc:
        return {"error": str(exc), "listed": None}

    errors = [_ERROR_CODES[a] for a in answers if a in _ERROR_CODES]
    if errors:
        return {"error": f"Spamhaus refused query: {', '.join(errors)}", "listed": None}
    return {"listed": [_CODES[a] for a in answers if a in _CODES], "error": None}
