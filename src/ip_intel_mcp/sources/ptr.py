"""Reverse DNS (PTR) with forward-confirmation (FCrDNS): the PTR hostname is
resolved back to A/AAAA and must contain the queried IP to count as valid."""

import ipaddress

from .. import net


def _same_address(candidate: str, ip: str) -> bool:
    try:
        return ipaddress.ip_address(candidate.rstrip(".")) == ipaddress.ip_address(ip)
    except ValueError:
        return False


async def _forward(hostname: str) -> tuple[set[str], str | None]:
    addresses: set[str] = set()
    for rtype in ("A", "AAAA"):
        try:
            answers = await net.resolve(hostname, rtype)
        except (TimeoutError, RuntimeError) as exc:
            return addresses, f"forward {rtype} failed: {exc}"
        addresses.update(answers)
    return addresses, None


async def lookup(ip: str) -> dict:
    try:
        names = await net.resolve(
            net.reverse_name(ip, ".in-addr.arpa" if "." in ip else ".ip6.arpa"), "PTR"
        )
    except (TimeoutError, RuntimeError) as exc:
        return {"error": str(exc)}
    if not names:
        return {"ptr": None, "forward_confirmed": False, "error": None}

    hostname = names[0].rstrip(".").lower()
    addresses, forward_error = await _forward(hostname)
    confirmed = any(_same_address(a, ip) for a in addresses)
    return {
        "ptr": names,
        "forward_hostname": hostname,
        "forward_addresses": sorted(addresses) or None,
        "forward_confirmed": confirmed,
        "error": forward_error,
    }
