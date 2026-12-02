"""Key-gated Shodan search for IPs serving a hostname."""

import httpx

from .. import config, net

_ENDPOINT = "https://api.shodan.io/shodan/host/search"


async def find_ips_by_hostname(hostname: str) -> dict:
    if not config.SHODAN_API_KEY:
        return {
            "status": "stale",
            "enabled": False,
            "error": "SHODAN_API_KEY is not configured",
            "ips": [],
        }
    try:
        response = await net.http().get(
            _ENDPOINT,
            params={"query": f"hostname:{hostname}", "key": config.SHODAN_API_KEY},
        )
    except httpx.HTTPError as exc:
        return {
            "status": "stale",
            "error": f"Shodan request failed: {type(exc).__name__}",
            "ips": [],
        }

    if response.status_code != 200:
        return {
            "status": "http-404" if response.status_code == 404 else "stale",
            "error": f"Shodan HTTP {response.status_code}",
            "retry_after": net.retry_after(response),
            "ips": [],
        }

    try:
        data = response.json()
    except ValueError as exc:
        return {"status": "stale", "error": f"Shodan returned invalid JSON: {exc}", "ips": []}
    if not isinstance(data, dict):
        return {
            "status": "stale",
            "error": "Shodan returned an invalid response shape",
            "ips": [],
        }
    if data.get("error"):
        return {
            "status": "stale",
            "error": f"Shodan search failed: {data['error']}",
            "ips": [],
        }

    matches = data.get("matches", [])
    if not isinstance(matches, list):
        return {
            "status": "stale",
            "error": "Shodan returned malformed search matches",
            "ips": [],
        }
    malformed = any(not isinstance(item, dict) for item in matches)
    matches = [
        {
            "ip": item.get("ip_str"),
            "ports": item.get("ports") or [],
            "hostnames": item.get("hostnames") or [],
            "organization": item.get("org"),
            "isp": item.get("isp"),
            "last_seen": item.get("timestamp"),
        }
        for item in matches
        if isinstance(item, dict) and item.get("ip_str")
    ]
    total = data.get("total")
    return {
        "status": "stale" if malformed else "ok",
        "enabled": True,
        "ips": matches,
        "total": total,
        "matches_truncated": isinstance(total, int) and total > len(matches),
        **({"error": "Shodan returned malformed search matches"} if malformed else {}),
    }
