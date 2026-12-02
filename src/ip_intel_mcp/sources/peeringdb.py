"""Keyless network, exchange, and facility data from PeeringDB."""

import asyncio

import httpx

from .. import net

_ENDPOINT = "https://www.peeringdb.com/api"


def _retry_after(*results: dict) -> int | None:
    return next(
        (result["retry_after"] for result in results if result.get("retry_after") is not None),
        None,
    )


def _retry_fields(*results: dict) -> dict:
    retry_after = _retry_after(*results)
    return {"retry_after": retry_after} if retry_after is not None else {}


async def _get(resource: str, params: dict) -> dict:
    try:
        response = await net.http().get(f"{_ENDPOINT}/{resource}", params=params)
    except httpx.HTTPError as exc:
        return {
            "status": "stale",
            "error": f"PeeringDB request failed: {type(exc).__name__}",
            "data": [],
        }
    if response.status_code != 200:
        return {
            "status": "http-404" if response.status_code == 404 else "stale",
            "error": f"PeeringDB HTTP {response.status_code}",
            "retry_after": net.retry_after(response),
            "data": [],
        }
    try:
        payload = response.json()
    except ValueError as exc:
        return {
            "status": "stale",
            "error": f"PeeringDB returned invalid JSON: {exc}",
            "data": [],
        }
    if not isinstance(payload, dict) or not isinstance(payload.get("data"), list):
        return {"status": "stale", "error": "PeeringDB response has an invalid shape", "data": []}
    if any(not isinstance(item, dict) for item in payload["data"]):
        return {
            "status": "stale",
            "error": "PeeringDB response contains malformed records",
            "data": [],
        }
    return {"status": "ok", "data": payload["data"]}


async def lookup(asn: str) -> dict:
    asn_number = int(asn.removeprefix("AS"))
    networks = await _get("net", {"asn": asn_number})
    if not networks["data"]:
        return {
            "status": networks["status"],
            "network": None,
            "exchanges": {
                "status": networks["status"],
                "items": [],
                **({"error": networks["error"]} if networks.get("error") else {}),
            },
            "facilities": {
                "status": networks["status"],
                "items": [],
                **({"error": networks["error"]} if networks.get("error") else {}),
            },
            **({"error": networks["error"]} if networks.get("error") else {}),
            **(
                {"retry_after": networks["retry_after"]}
                if networks.get("retry_after") is not None
                else {}
            ),
        }

    network = networks["data"][0]
    network_id = network.get("id")
    if not network_id:
        return {
            "status": "stale",
            "network": None,
            "exchanges": {"status": "stale", "items": [], "error": "PeeringDB network has no id"},
            "facilities": {"status": "stale", "items": [], "error": "PeeringDB network has no id"},
        }

    ixlan, netfac = await asyncio.gather(
        _get("netixlan", {"net_id": network_id}),
        _get("netfac", {"net_id": network_id}),
    )
    ix_ids = sorted({item["ix_id"] for item in ixlan["data"] if item.get("ix_id")})
    fac_ids = sorted({item["fac_id"] for item in netfac["data"] if item.get("fac_id")})
    exchanges, facilities = await asyncio.gather(
        _get("ix", {"id__in": ",".join(map(str, ix_ids))}) if ix_ids else _empty(),
        _get("fac", {"id__in": ",".join(map(str, fac_ids))}) if fac_ids else _empty(),
    )
    exchange_info = {item.get("id"): item for item in exchanges["data"]}
    facility_info = {item.get("id"): item for item in facilities["data"]}

    exchange_status = (
        ixlan["status"] if ixlan["status"] != "ok" else exchanges["status"]
    )
    facility_status = (
        netfac["status"] if netfac["status"] != "ok" else facilities["status"]
    )
    return {
        "status": "stale"
        if "stale" in {exchange_status, facility_status}
        else "http-404"
        if "http-404" in {exchange_status, facility_status}
        else "ok",
        "network": {
            "name": network.get("name"),
            "asn": network.get("asn"),
            "network_type": network.get("info_type"),
            "network_types": network.get("info_types") or [],
            "website": network.get("website"),
            "country": network.get("country"),
        },
        "exchanges": {
            "status": exchange_status,
            "items": [
                {
                    "name": exchange_info.get(item.get("ix_id"), {}).get("name") or item.get("name"),
                    "city": exchange_info.get(item.get("ix_id"), {}).get("city"),
                    "country": exchange_info.get(item.get("ix_id"), {}).get("country"),
                    "speed_mbps": item.get("speed"),
                    "operational": item.get("operational"),
                }
                for item in ixlan["data"]
            ],
            **(
                {"error": ixlan.get("error") or exchanges.get("error")}
                if ixlan.get("error") or exchanges.get("error")
                else {}
            ),
            **_retry_fields(ixlan, exchanges),
        },
        "facilities": {
            "status": facility_status,
            "items": [
                {
                    "name": facility_info.get(item.get("fac_id"), {}).get("name") or item.get("name"),
                    "city": facility_info.get(item.get("fac_id"), {}).get("city"),
                    "country": facility_info.get(item.get("fac_id"), {}).get("country"),
                }
                for item in netfac["data"]
            ],
            **(
                {"error": netfac.get("error") or facilities.get("error")}
                if netfac.get("error") or facilities.get("error")
                else {}
            ),
            **_retry_fields(netfac, facilities),
        },
    }


async def _empty() -> dict:
    return {"status": "ok", "data": []}
