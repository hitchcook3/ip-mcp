"""RDAP registration data (JSON successor of WHOIS, routed to the right RIR)."""

import httpx

from .. import net

_ENDPOINT = "https://rdap.org/ip/"


def _abuse_email(entity: dict) -> str | None:
    for item in entity.get("vcardArray", [None, []])[1]:
        if item and item[0] == "email":
            return item[3]
    return None


async def lookup(ip: str) -> dict:
    try:
        data = await net.get_json(_ENDPOINT + ip)
    except httpx.HTTPStatusError as exc:
        return {
            "error": f"RDAP HTTP {exc.response.status_code}",
            "retry_after": net.retry_after(exc.response),
        }
    except (httpx.HTTPError, ValueError) as exc:
        return {"error": f"RDAP failed: {type(exc).__name__}: {exc}"}

    abuse = None
    events = {}
    for event in data.get("events", []):
        events[event.get("eventAction", "?")] = event.get("eventDate")
    for entity in data.get("entities", []):
        if "abuse" in entity.get("roles", []):
            abuse = _abuse_email(entity)
            break

    remarks = [
        r.get("description", [""])[0]
        for r in data.get("remarks", [])
        if r.get("description")
    ]
    return {
        "name": data.get("name"),
        "network_type": data.get("type"),
        "country": data.get("country"),
        "range": [data.get("startAddress"), data.get("endAddress")],
        "handle": data.get("handle"),
        "abuse_contact": abuse,
        "events": events or None,
        "remarks": remarks or None,
        "error": None,
    }
