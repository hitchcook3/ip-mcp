"""Shodan InternetDB: free, keyless JSON with open ports, hostnames, CPEs,
software vulns and tags. 404 means "no data for this IP" (not an error)."""

import httpx

from .. import net

_ENDPOINT = "https://internetdb.shodan.io/"


async def lookup(ip: str) -> dict:
    try:
        resp = await net.http().get(_ENDPOINT + ip)
    except httpx.HTTPError as exc:
        return {"error": f"InternetDB failed: {exc}"}

    if resp.status_code == 404:
        return {"error": "no InternetDB data for this IP"}
    if resp.status_code == 429:
        return {"error": "InternetDB rate limit reached"}
    if resp.status_code != 200:
        return {"error": f"InternetDB HTTP {resp.status_code}"}

    data = resp.json()
    return {
        "ports": data.get("ports") or [],
        "hostnames": data.get("hostnames") or [],
        "cpes": data.get("cpes") or [],
        "vulns": data.get("vulns") or [],
        "tags": data.get("tags") or [],
        "error": None,
    }
