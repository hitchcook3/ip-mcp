"""Team Cymru IP-to-ASN mapping over DNS TXT records (no auth, no key)."""

import ipaddress

from .. import net

_ZONE = ".origin.asn.cymru.com"
_ZONE6 = ".origin6.asn.cymru.com"


def _query_name(ip: str) -> str:
    addr = ipaddress.ip_address(ip)
    if addr.version == 4:
        return ".".join(reversed(addr.exploded.split("."))) + _ZONE
    nibbles = addr.exploded.replace(":", "")
    return ".".join(reversed(nibbles)) + _ZONE6


def _parse(records: list[str]) -> dict | None:
    rows = []
    for record in records:
        parts = [p.strip() for p in record.split("|")]
        if len(parts) < 5:
            continue
        rows.append(
            {
                "asn": parts[0],
                "prefix": parts[1],
                "country": parts[2] or None,
                "registry": parts[3] or None,
                "allocated": parts[4] or None,
            }
        )
    if not rows:
        return None
    rows[0]["all_origin_asns"] = [r["asn"] for r in rows]
    return rows[0]


async def lookup(ip: str) -> dict:
    try:
        parsed = _parse(await net.resolve(_query_name(ip), "TXT"))
    except (TimeoutError, RuntimeError) as exc:
        return {"error": str(exc)}
    if parsed is None:
        return {"error": "no Cymru origin record"}
    return parsed
