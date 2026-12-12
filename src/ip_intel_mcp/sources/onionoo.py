"""Tor Onionoo: rich metadata for Tor relays.

Note: Onionoo's `search` parameter truncates IPv4 to /24, so the /24 result
set is filtered down to relays that actually use the exact queried address.
"""

import ipaddress

import httpx

from .. import net

_ENDPOINT = "https://onionoo.torproject.org/details"


def _addresses(relay: dict) -> set[str]:
    addrs = set()
    for value in [*(relay.get("or_addresses") or []), *(relay.get("exit_addresses") or [])]:
        host = value.rsplit(":", 1)[0].strip("[]")
        try:
            addrs.add(str(ipaddress.ip_address(host)))
        except ValueError:
            continue
    return addrs


def _relay(relay: dict) -> dict:
    return {
        "nickname": relay.get("nickname"),
        "fingerprint": relay.get("fingerprint"),
        "flags": relay.get("flags"),
        "running": relay.get("running"),
        "country": relay.get("country_name") or relay.get("country"),
        "asn": relay.get("as"),
        "as_name": relay.get("as_name"),
        "advertised_bandwidth_bytes_per_sec": relay.get("advertised_bandwidth"),
        "first_seen": relay.get("first_seen"),
        "last_seen": relay.get("last_seen"),
        "exit_policy_summary": relay.get("exit_policy_summary"),
    }


async def lookup(ip: str) -> dict:
    address = str(ipaddress.ip_address(ip))
    try:
        data = await net.get_json(_ENDPOINT, params={"search": address, "type": "relay"})
    except httpx.HTTPStatusError as exc:
        return {
            "error": f"Onionoo HTTP {exc.response.status_code}",
            "retry_after": net.retry_after(exc.response),
        }
    except (httpx.HTTPError, ValueError) as exc:
        return {"error": f"Onionoo failed: {type(exc).__name__}: {exc}"}

    relays = [_relay(r) for r in data.get("relays", []) if address in _addresses(r)]
    return {"relay_count": len(relays), "relays": relays, "error": None}
