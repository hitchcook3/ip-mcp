"""ASN registration, announced prefixes, and BGP neighbors from open RIPE APIs."""

import asyncio

import httpx

from .. import net
from . import rdap_bootstrap

_RIPESTAT = "https://stat.ripe.net/data"
_RIPE_DB = "https://rest.db.ripe.net/search.json"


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
    if not isinstance(payload, dict):
        return {"status": "stale", "error": "RIPEstat returned an invalid response shape"}
    status_code = str(payload.get("status_code", "200"))
    if status_code != "200":
        return {
            "status": "http-404" if status_code == "404" else "stale",
            "error": f"RIPEstat HTTP {status_code}: {payload.get('status_message', 'upstream error')}",
        }
    data = payload.get("data")
    if not isinstance(data, dict):
        return {"status": "stale", "error": "RIPEstat returned an invalid data shape"}
    return {"status": "ok", **data}


async def _registration(asn: str) -> dict:
    bootstrap = await rdap_bootstrap.service_for_asn(asn)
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
            "error": bootstrap.get("error", "IANA bootstrap has no RDAP service for this ASN"),
            **bootstrap_meta,
        }
    try:
        data = await net.get_json(
            f"{bootstrap['service'].rstrip('/')}/autnum/{asn.removeprefix('AS')}"
        )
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

    def entity_name(entity: dict) -> str | None:
        vcard = entity.get("vcardArray")
        if (
            not isinstance(vcard, list)
            or len(vcard) < 2
            or not isinstance(vcard[1], list)
        ):
            return None
        for field in vcard[1]:
            if (
                isinstance(field, list)
                and len(field) > 3
                and isinstance(field[0], str)
                and field[0] in {"fn", "org"}
            ):
                return field[3]
        return None

    entities = []
    raw_entities = data.get("entities", [])
    malformed_entities = not isinstance(raw_entities, list)
    if not isinstance(raw_entities, list):
        raw_entities = []
    for entity in raw_entities:
        if not isinstance(entity, dict):
            malformed_entities = True
            continue
        roles = entity.get("roles", [])
        if not isinstance(roles, list):
            malformed_entities = True
            roles = []
        entities.append(
            {
                "handle": entity.get("handle"),
                "roles": roles,
                "name": entity_name(entity),
            }
        )
    sponsor = data.get("sponsoringOrganization") or {}
    if not isinstance(sponsor, dict):
        sponsor = {}
    return {
        "status": "stale" if malformed_entities else "ok",
        **bootstrap_meta,
        "handle": data.get("handle"),
        "name": data.get("name"),
        "start_autnum": data.get("startAutnum"),
        "end_autnum": data.get("endAutnum"),
        "country": data.get("country"),
        "entities": entities,
        "sponsoring_organization": sponsor.get("name") or sponsor.get("handle"),
        **(
            {"error": "RDAP returned malformed ASN entities"}
            if malformed_entities
            else {}
        ),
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

    if not isinstance(payload, dict):
        return {
            "status": "stale",
            "items": [],
            "error": "RIPE Database returned an invalid response shape",
        }
    objects_container = payload.get("objects", {})
    if not isinstance(objects_container, dict):
        return {
            "status": "stale",
            "items": [],
            "error": "RIPE Database returned malformed objects",
        }
    objects = objects_container.get("object", [])
    if not isinstance(objects, list):
        return {
            "status": "stale",
            "items": [],
            "error": "RIPE Database returned malformed objects",
        }
    items = []
    malformed = False
    for obj in objects:
        if not isinstance(obj, dict):
            malformed = True
            continue
        attributes_container = obj.get("attributes", {})
        attributes = (
            attributes_container.get("attribute", [])
            if isinstance(attributes_container, dict)
            else None
        )
        if not isinstance(attributes, list):
            malformed = True
            continue
        fields = {}
        for item in attributes:
            if not isinstance(item, dict):
                malformed = True
                continue
            fields[item.get("name")] = item.get("value")
        prefix = fields.get("route") or fields.get("route6")
        if prefix:
            if not isinstance(prefix, str):
                malformed = True
                continue
            items.append(
                {
                    "prefix": prefix,
                    "family": "ipv6" if ":" in prefix else "ipv4",
                    "netname": fields.get("netname"),
                    "description": fields.get("descr"),
                    "organization": fields.get("org"),
                }
            )
    return {
        "status": "stale" if malformed else "ok",
        "items": items,
        **({"error": "RIPE Database returned malformed route objects"} if malformed else {}),
    }


async def lookup(asn: str) -> dict:
    registration, prefixes, neighbors, routes = await asyncio.gather(
        _registration(asn),
        _ripe("announced-prefixes", asn),
        _ripe("asn-neighbours", asn),
        _route_objects(asn),
    )
    announced = prefixes.get("prefixes") or []
    if not isinstance(announced, list):
        prefixes = {
            **prefixes,
            "status": "stale",
            "error": "RIPEstat returned malformed announced prefixes",
        }
        announced = []
    elif any(not isinstance(item, dict) for item in announced):
        prefixes = {
            **prefixes,
            "status": "stale",
            "error": "RIPEstat returned malformed announced prefixes",
        }
    announced = [item for item in announced if isinstance(item, dict)]
    invalid_prefix = any(
        not isinstance(item.get("prefix"), str)
        for item in announced
    )
    if invalid_prefix:
        prefixes = {
            **prefixes,
            "status": "stale",
            "error": "RIPEstat returned malformed announced prefixes",
        }
        announced = [item for item in announced if isinstance(item.get("prefix"), str)]
    neighbors_data = neighbors.get("neighbours") or []
    if not isinstance(neighbors_data, list):
        neighbors = {
            **neighbors,
            "status": "stale",
            "error": "RIPEstat returned malformed ASN neighbors",
        }
        neighbors_data = []
    elif any(not isinstance(item, dict) for item in neighbors_data):
        neighbors = {
            **neighbors,
            "status": "stale",
            "error": "RIPEstat returned malformed ASN neighbors",
        }
    neighbors_data = [item for item in neighbors_data if isinstance(item, dict)]
    upstream = [item for item in neighbors_data if item.get("type") == "left"]
    downstream = [item for item in neighbors_data if item.get("type") == "right"]
    peers = [item for item in neighbors_data if item.get("type") not in ("left", "right")]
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
