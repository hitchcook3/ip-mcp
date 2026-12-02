"""RIPEstat Data API: global BGP routing status for an IP/prefix (open, keyless)."""

import httpx

from .. import net

_ENDPOINT = "https://stat.ripe.net/data/prefix-overview/data.json"


async def lookup(ip: str) -> dict:
    try:
        payload = await net.get_json(_ENDPOINT, params={"resource": ip})
    except httpx.HTTPStatusError as exc:
        return {
            "error": f"RIPEstat HTTP {exc.response.status_code}",
            "retry_after": net.retry_after(exc.response),
        }
    except (httpx.HTTPError, ValueError) as exc:
        return {"error": f"RIPEstat failed: {type(exc).__name__}: {exc}"}

    status_code = str(payload.get("status_code", "200"))
    if status_code != "200":
        return {
            "error": f"RIPEstat HTTP {status_code}: {payload.get('status_message', 'upstream error')}",
        }
    data = payload.get("data", {})
    return {
        "prefix": data.get("resource"),
        "announced": data.get("is_announced", False),
        "asns": [
            {"asn": a.get("asn"), "holder": a.get("holder")} for a in data.get("asns", [])
        ],
        "block": data.get("block"),
        "error": None,
    }
