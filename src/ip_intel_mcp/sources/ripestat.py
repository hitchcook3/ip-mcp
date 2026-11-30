"""RIPEstat Data API: global BGP routing status for an IP/prefix (open, keyless)."""

import httpx

from .. import net

_ENDPOINT = "https://stat.ripe.net/data/prefix-overview/data.json"


async def lookup(ip: str) -> dict:
    try:
        data = (await net.get_json(_ENDPOINT, params={"resource": ip})).get("data", {})
    except httpx.HTTPStatusError as exc:
        return {"error": f"RIPEstat HTTP {exc.response.status_code}"}
    except (httpx.HTTPError, ValueError) as exc:
        return {"error": f"RIPEstat failed: {type(exc).__name__}: {exc}"}

    return {
        "prefix": data.get("resource"),
        "announced": data.get("is_announced", False),
        "asns": [
            {"asn": a.get("asn"), "holder": a.get("holder")} for a in data.get("asns", [])
        ],
        "block": data.get("block"),
        "error": None,
    }
