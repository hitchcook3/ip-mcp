"""Reverse DNS (PTR) lookup via in-addr.arpa / ip6.arpa."""

from .. import net


async def lookup(ip: str) -> dict:
    try:
        names = await net.resolve(net.reverse_name(ip, ".in-addr.arpa" if "." in ip else ".ip6.arpa"), "PTR")
    except (TimeoutError, RuntimeError) as exc:
        return {"error": str(exc)}
    return {"ptr": names or None, "error": None}
