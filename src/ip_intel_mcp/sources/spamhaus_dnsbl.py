"""Spamhaus ZEN DNSBL over plain DNS: SBL (spam), XBL (exploits/botnets),
PBL (policy/residential). Requires a resolver Spamhaus accepts (not 8.8.8.8
or 1.1.1.1); set INTEL_DNS_SERVERS to a local recursive resolver if needed."""

import ipaddress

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
_ERROR_RANGE = ipaddress.ip_network("127.255.255.0/24")
_LISTING_CODES = {f"127.0.0.{code}" for code in range(2, 12)}


async def lookup(ip: str) -> dict:
    try:
        answers = await net.resolve(net.reverse_name(ip, _ZONE), "A")
    except (TimeoutError, RuntimeError) as exc:
        return {"error": str(exc), "listed": None}

    errors = [
        _ERROR_CODES.get(answer, f"unknown resolver error code {answer}")
        for answer in answers
        if ipaddress.ip_address(answer) in _ERROR_RANGE
    ]
    if errors:
        return {"error": f"Spamhaus refused query: {', '.join(errors)}", "listed": None}
    return {
        "listed": [
            _CODES.get(answer, f"Spamhaus ZEN listing ({answer})")
            for answer in answers
            if answer in _LISTING_CODES
        ],
        "error": None,
    }
