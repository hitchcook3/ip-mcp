"""RDAP registration data (JSON successor of WHOIS, routed to the right RIR)."""

import httpx

from .. import net
from . import rdap_bootstrap


def _abuse_email(entity: dict) -> str | None:
    vcard = entity.get("vcardArray")
    if (
        not isinstance(vcard, list)
        or len(vcard) < 2
        or not isinstance(vcard[1], list)
    ):
        return None
    for item in vcard[1]:
        if isinstance(item, list) and len(item) > 3 and item[0] == "email":
            return item[3]
    return None


async def lookup(ip: str) -> dict:
    bootstrap = await rdap_bootstrap.service_for_ip(ip)
    bootstrap_meta = {"bootstrap_status": bootstrap["status"]}
    if bootstrap.get("error"):
        bootstrap_meta["bootstrap_error"] = bootstrap["error"]
    if bootstrap.get("cache_error"):
        bootstrap_meta["bootstrap_cache_error"] = bootstrap["cache_error"]
    if bootstrap.get("retry_after") is not None:
        bootstrap_meta["bootstrap_retry_after"] = bootstrap["retry_after"]
    if not bootstrap.get("service"):
        return {
            "status": "stale",
            "error": bootstrap.get("error", "IANA bootstrap has no RDAP service for this address"),
            **bootstrap_meta,
        }
    try:
        data = await net.get_json(f"{bootstrap['service'].rstrip('/')}/ip/{ip}")
    except httpx.HTTPStatusError as exc:
        return {
            "status": "http-404" if exc.response.status_code == 404 else "stale",
            "error": f"RDAP HTTP {exc.response.status_code}",
            "retry_after": net.retry_after(exc.response),
            **bootstrap_meta,
        }
    except (httpx.HTTPError, ValueError) as exc:
        return {
            "status": "stale",
            "error": f"RDAP failed: {type(exc).__name__}: {exc}",
            **bootstrap_meta,
        }
    if not isinstance(data, dict):
        return {
            "status": "stale",
            "error": "RDAP returned an invalid response shape",
            **bootstrap_meta,
        }

    abuse = None
    malformed = False
    events = {}
    raw_events = data.get("events", [])
    if not isinstance(raw_events, list):
        raw_events = []
        malformed = True
    for event in raw_events:
        if isinstance(event, dict):
            action = event.get("eventAction", "?")
            if isinstance(action, str):
                events[action] = event.get("eventDate")
            else:
                malformed = True
        else:
            malformed = True
    raw_entities = data.get("entities", [])
    if not isinstance(raw_entities, list):
        raw_entities = []
        malformed = True
    for entity in raw_entities:
        if not isinstance(entity, dict):
            malformed = True
            continue
        roles = entity.get("roles", [])
        if not isinstance(roles, list):
            malformed = True
            continue
        if "abuse" in roles:
            abuse = _abuse_email(entity)
            break

    raw_remarks = data.get("remarks", [])
    if not isinstance(raw_remarks, list):
        raw_remarks = []
        malformed = True
    remarks = [
        r.get("description", [""])[0]
        for r in raw_remarks
        if isinstance(r, dict) and isinstance(r.get("description"), list) and r["description"]
    ]
    return {
        "status": "stale" if malformed else "ok",
        **bootstrap_meta,
        "name": data.get("name"),
        "network_type": data.get("type"),
        "country": data.get("country"),
        "range": [data.get("startAddress"), data.get("endAddress")],
        "handle": data.get("handle"),
        "abuse_contact": abuse,
        "events": events or None,
        "remarks": remarks or None,
        "error": "RDAP returned malformed event or entity data" if malformed else None,
    }
