"""ASN registration, announced prefixes, and BGP neighbors from open RIPE APIs."""

import asyncio

import httpx

from .. import net

_RIPESTAT = "https://stat.ripe.net/data"
_RIPE_DB = "https://rest.db.ripe.net/search.json"
_RDAP = "https://rdap.org/autnum/"


async def _ripe(endpoint: str, asn: str) -> dict:
    try:
        payload = await net.get_json(
            f"{_RIPESTAT}/{endpoint}/data.json",
            params={"resource": asn},
        )
    except httpx.HTTPStatusError as exc:
        return {
            "status": "http-404" if exc.response.status_code == 404 else "stale",
            "error": f"RIPEstat HTTP {exc.response.status_code}",
            "retry_after": net.retry_after(exc.response),
        }
    except (httpx.HTTPError, ValueError) as exc:
        return {"status": "stale", "error": f"RIPEstat failed: {type(exc).__name__}: {exc}"}
    status_code = str(payload.get("status_code", "200"))
    if status_code != "200":
        return {
            "status": "http-404" if status_code == "404" else "stale",
            "error": f"RIPEstat HTTP {status_code}: {payload.get('status_message', 'upstream error')}",
        }
    return {"status": "ok", **payload.get("data", {})}


async def _registration(asn: str) -> dict:
    try:
        data = await net.get_json(_RDAP + asn.removeprefix("AS"))
    except httpx.HTTPStatusError as exc:
        return {
            "status": "http-404" if exc.response.status_code == 404 else "stale",
            "error": f"RDAP HTTP {exc.response.status_code}",
            "retry_after": net.retry_after(exc.response),
        }
    except (httpx.HTTPError, ValueError) as exc:
        return {"status": "stale", "error": f"RDAP failed: {type(exc).__name__}: {exc}"}

    def entity_name(entity: dict) -> str | None:
        vcard = entity.get("vcardArray")
        if not isinstance(vcard, list) or len(vcard) < 2:
            return None
        for field in vcard[1]:
            if len(field) > 3 and field[0] in {"fn", "org"}:
                return field[3]
        return None

    entities = []
    for entity in data.get("entities", []):
        entities.append(
            {
                "handle": entity.get("handle"),
                "roles": entity.get("roles", []),
                "name": entity_name(entity),
            }
        )
    sponsor = data.get("sponsoringOrganization") or {}
    if not isinstance(sponsor, dict):
        sponsor = {}
    return {
        "status": "ok",
        "handle": data.get("handle"),
        "name": data.get("name"),
        "start_autnum": data.get("startAutnum"),
        "end_autnum": data.get("endAutnum"),
        "country": data.get("country"),
        "entities": entities,
        "sponsoring_organization": sponsor.get("name") or sponsor.get("handle"),
    }


async def _route_objects(asn: str) -> dict:
    try:
        payload = await net.get_json(
            _RIPE_DB,
            params={
                "query-string": asn,
                "inverse-attribute": "origin",
                "type-filter": "route,route6",
            },
        )
    except httpx.HTTPStatusError as exc:
        return {
            "status": "http-404" if exc.response.status_code == 404 else "stale",
            "items": [],
            "error": f"RIPE Database HTTP {exc.response.status_code}",
            "retry_after": net.retry_after(exc.response),
        }
    except (httpx.HTTPError, ValueError) as exc:
        return {
            "status": "stale",
            "items": [],
            "error": f"RIPE Database failed: {type(exc).__name__}: {exc}",
        }

    objects = payload.get("objects", {}).get("object", [])
    items = []
    for obj in objects:
        attributes = obj.get("attributes", {}).get("attribute", [])
        fields = {item.get("name"): item.get("value") for item in attributes}
        prefix = fields.get("route") or fields.get("route6")
        if prefix:
            items.append(
                {
                    "prefix": prefix,
                    "family": "ipv6" if ":" in prefix else "ipv4",
                    "netname": fields.get("netname"),
                    "description": fields.get("descr"),
                    "organization": fields.get("org"),
                }
            )
    return {"status": "ok", "items": items}


async def lookup(asn: str) -> dict:
    registration, prefixes, neighbors, routes = await asyncio.gather(
        _registration(asn),
        _ripe("announced-prefixes", asn),
        _ripe("asn-neighbours", asn),
        _route_objects(asn),
    )
    announced = prefixes.get("prefixes") or []
    neighbors_data = neighbors.get("neighbours") or []
    upstream = [item for item in neighbors_data if item.get("type") == "left"]
    downstream = [item for item in neighbors_data if item.get("type") == "right"]
    peers = [item for item in neighbors_data if item.get("type") not in {"left", "right"}]
    return {
        "asn": asn,
        "registration": registration,
        "prefixes": {
            "status": prefixes["status"],
            "items": [
                {
                    "prefix": item.get("prefix"),
                    "family": "ipv6" if ":" in (item.get("prefix") or "") else "ipv4",
                    "timelines": item.get("timelines"),
                }
                for item in announced
            ],
            **({"error": prefixes["error"]} if prefixes.get("error") else {}),
            **(
                {"retry_after": prefixes["retry_after"]}
                if prefixes.get("retry_after") is not None
                else {}
            ),
        },
        "neighbors": {
            "status": neighbors["status"],
            "upstream": upstream,
            "downstream": downstream,
            "peers": peers,
            **({"error": neighbors["error"]} if neighbors.get("error") else {}),
            **(
                {"retry_after": neighbors["retry_after"]}
                if neighbors.get("retry_after") is not None
                else {}
            ),
        },
        "route_objects": routes,
    }
