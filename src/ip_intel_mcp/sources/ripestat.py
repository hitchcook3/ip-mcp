"""RIPEstat Data API endpoints (open, keyless): BGP prefix overview,
geolocation, and the authoritative abuse-contact finder."""

import httpx

from .. import net

_BASE = "https://stat.ripe.net/data"


async def _data(endpoint: str, ip: str) -> dict | None:
    try:
        return (await net.get_json(f"{_BASE}/{endpoint}/data.json", params={"resource": ip})).get("data", {})
    except httpx.HTTPStatusError as exc:
        raise RuntimeError(f"RIPEstat {endpoint} HTTP {exc.response.status_code}") from exc
    except (httpx.HTTPError, ValueError) as exc:
        raise RuntimeError(f"RIPEstat {endpoint} failed: {type(exc).__name__}: {exc}") from exc


async def lookup(ip: str) -> dict:
    try:
        data = await _data("prefix-overview", ip)
    except RuntimeError as exc:
        return {"error": str(exc)}
    return {
        "prefix": data.get("resource"),
        "announced": data.get("is_announced", False),
        "asns": [{"asn": a.get("asn"), "holder": a.get("holder")} for a in data.get("asns", [])],
        "block": data.get("block"),
        "error": None,
    }


async def geoloc(ip: str) -> dict:
    try:
        data = await _data("geoloc", ip)
    except RuntimeError as exc:
        return {"error": str(exc)}
    located = data.get("located_resources") or []
    locations = located[0].get("locations", []) if located else []
    return {
        "locations": [
            {"country": l.get("country"), "city": l.get("city")}
            for l in locations
        ] or None,
        "error": None,
    }


async def abuse_contact(ip: str) -> dict:
    try:
        data = await _data("abuse-contact-finder", ip)
    except RuntimeError as exc:
        return {"error": str(exc)}
    return {
        "abuse_contacts": data.get("abuse_contacts") or None,
        "authoritative_rir": data.get("authoritative_rir"),
        "error": None,
    }
