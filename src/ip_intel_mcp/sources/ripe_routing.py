"""RIPEstat route-collector observations and RPKI validation."""

import httpx

from .. import net

_ENDPOINT = "https://stat.ripe.net/data"


async def _lookup(endpoint: str, params: dict) -> dict:
    try:
        payload = await net.get_json(f"{_ENDPOINT}/{endpoint}/data.json", params=params)
    except httpx.HTTPStatusError as exc:
        return {
            "source_status": "http-404" if exc.response.status_code == 404 else "stale",
            "error": f"RIPEstat HTTP {exc.response.status_code}",
            "retry_after": net.retry_after(exc.response),
        }
    except (httpx.HTTPError, ValueError) as exc:
        return {
            "source_status": "stale",
            "error": f"RIPEstat failed: {type(exc).__name__}: {exc}",
        }
    if not isinstance(payload, dict):
        return {
            "source_status": "stale",
            "error": "RIPEstat returned an invalid response shape",
        }
    status_code = str(payload.get("status_code", "200"))
    if status_code != "200":
        return {
            "source_status": "http-404" if status_code == "404" else "stale",
            "error": (
                f"RIPEstat HTTP {status_code}: "
                f"{payload.get('status_message', 'upstream error')}"
            ),
        }
    data = payload.get("data")
    if not isinstance(data, dict):
        return {
            "source_status": "stale",
            "error": "RIPEstat returned an invalid data shape",
        }
    return {"source_status": "ok", **data}


async def looking_glass(prefix: str) -> dict:
    result = await _lookup("looking-glass", {"resource": prefix})
    if result["source_status"] != "ok":
        return {
            "status": result["source_status"],
            "error": result.get("error"),
            "observations": [],
            **(
                {"retry_after": result["retry_after"]}
                if result.get("retry_after") is not None
                else {}
            ),
        }

    observations = []
    malformed = False
    rrcs = result.get("rrcs", [])
    if not isinstance(rrcs, list):
        return {
            "status": "stale",
            "error": "RIPEstat returned malformed route collectors",
            "observations": [],
        }
    for rrc in rrcs:
        if not isinstance(rrc, dict) or not isinstance(rrc.get("peers", []), list):
            malformed = True
            continue
        for peer in rrc.get("peers", []):
            if not isinstance(peer, dict):
                malformed = True
                continue
            path = peer.get("as_path")
            if not path:
                continue
            if not isinstance(path, str):
                malformed = True
                continue
            observations.append(
                {
                    "collector": rrc.get("rrc"),
                    "location": rrc.get("location"),
                    "scope": rrc.get("scope"),
                    "prefix": peer.get("prefix") or prefix,
                    "as_path": path,
                    "origin": peer.get("asn_origin"),
                    "peer": peer.get("peer"),
                    "last_updated": peer.get("last_updated") or peer.get("latest_time"),
                }
            )
    return {
        "status": "stale" if malformed else "ok",
        "observations": observations[:100],
        "observations_truncated": len(observations) > 100,
        **(
            {"error": "RIPEstat returned malformed route observations"}
            if malformed
            else {}
        ),
    }


async def rpki_validation(prefix: str, origin: str) -> dict:
    result = await _lookup(
        "rpki-validation",
        {"resource": f"AS{origin}", "prefix": prefix},
    )
    if result["source_status"] != "ok":
        return {
            "status": result["source_status"],
            "origin": origin,
            "error": result.get("error"),
            **(
                {"retry_after": result["retry_after"]}
                if result.get("retry_after") is not None
                else {}
            ),
        }
    roas = result.get("validating_roas", [])
    malformed = not isinstance(roas, list)
    if malformed:
        roas = []
    return {
        "status": "stale" if malformed else "ok",
        "origin": origin,
        "prefix": result.get("prefix", prefix),
        "validity": result.get("status"),
        "validating_roas": roas,
        "validator": result.get("validator"),
        **(
            {"error": "RIPEstat returned malformed RPKI data"}
            if malformed
            else {}
        ),
    }
