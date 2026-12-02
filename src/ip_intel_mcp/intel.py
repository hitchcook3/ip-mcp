"""Composition layer for the intelligence tools exposed by the MCP server."""

import asyncio

from . import blocklists, config, net, sources
from .cache import cache as ttl

_DOMAIN_RECORDS = {
    "A": "A",
    "AAAA": "AAAA",
    "NS": "NS",
    "MX": "MX",
    "SOA": "SOA",
    "TXT": "TXT",
    "DMARC": "_dmarc",
}


def _source_result(result: dict) -> dict:
    """Attach a normalized source-health status without discarding source data."""
    if "status" in result:
        return result
    error = result.get("error")
    if not error or error == "no Cymru origin record":
        status = "ok"
    elif "HTTP 404" in error or "no InternetDB data" in error:
        status = "http-404"
    else:
        status = "stale"
    return {"status": status, **result}


async def enrich_ip_network(ip: str) -> dict:
    """Who owns and routes this IP: Cymru + RDAP + RIPEstat."""
    async def lookup_source(name: str, lookup) -> tuple[str, dict]:
        result = await ttl.call(f"{name}:{ip}", lambda: lookup(ip))
        return name, _source_result(result)

    results = await asyncio.gather(
        lookup_source("cymru", sources.cymru.lookup),
        lookup_source("rdap", sources.rdap.lookup),
        lookup_source("ripestat", sources.ripestat.lookup),
    )
    return {"ip": ip, **dict(results)}


async def check_ip_reputation(ip: str) -> dict:
    """Behavioral flags from cached blocklists and Spamhaus ZEN."""
    await blocklists.store.ensure_loaded()
    b = blocklists.store
    local_hits = b.lookup(ip)
    spamhaus = _source_result(
        await ttl.call(f"zen:{ip}", lambda: sources.spamhaus_dnsbl.lookup(ip))
    )

    return {
        "ip": ip,
        "blocklists": {
            **b.status(),
            "matched": local_hits or None,
        },
        "is_tor_exit": b.any_list(ip, blocklists.TOR_LISTS),
        "is_proxy": b.any_list(ip, blocklists.PROXY_LISTS),
        "is_anonymous": b.any_list(ip, blocklists.TOR_LISTS | blocklists.PROXY_LISTS),
        "is_drop_listed": b.any_list(ip, blocklists.DROP_LISTS),
        "is_blocklisted": b.any_list(ip, blocklists.BLOCK_LISTS),
        "spamhaus_zen": spamhaus,
        "matched_lists": local_hits or None,
    }


async def get_ip_exposure(ip: str) -> dict:
    """What this IP exposes: Shodan InternetDB + reverse DNS + Tor Onionoo."""
    async def lookup_source(name: str, lookup) -> tuple[str, dict]:
        result = await ttl.call(f"{name}:{ip}", lambda: lookup(ip))
        return name, _source_result(result)

    results = await asyncio.gather(
        lookup_source("internetdb", sources.shodan_internetdb.lookup),
        lookup_source("ptr", sources.ptr.lookup),
        lookup_source("tor_relay", sources.onionoo.lookup),
    )
    return {"ip": ip, **dict(results)}


async def investigate_ip_full(ip: str, partial: bool = True) -> dict:
    """Run all three dossiers concurrently, bounded by the configured timeout."""
    jobs = {
        "network": enrich_ip_network(ip),
        "reputation": check_ip_reputation(ip),
        "exposure": get_ip_exposure(ip),
    }
    tasks = {name: asyncio.create_task(job) for name, job in jobs.items()}
    done, pending = await asyncio.wait(
        tasks.values(),
        timeout=config.LOOKUP_TIMEOUT,
        return_when=asyncio.ALL_COMPLETED,
    )

    results = {}
    for name, task in tasks.items():
        if task in done:
            try:
                results[name] = await task
            except Exception as exc:
                results[name] = {
                    "status": "stale",
                    "error": f"{type(exc).__name__}: {exc}",
                }
        else:
            task.cancel()
            results[name] = {
                "status": "stale",
                "error": f"lookup timed out after {config.LOOKUP_TIMEOUT:g} seconds",
            }

    if pending:
        await asyncio.gather(*pending, return_exceptions=True)
        if not partial:
            raise TimeoutError(
                f"IP investigation exceeded {config.LOOKUP_TIMEOUT:g} seconds"
            )

    return {"ip": ip, **results, "partial": bool(pending)}


async def list_asn_resources(asn: str) -> dict:
    """Return ASN registration, announced prefixes, and BGP neighbor relationships."""
    try:
        return await asyncio.wait_for(
            sources.ripe_asn.lookup(asn),
            timeout=config.LOOKUP_TIMEOUT,
        )
    except TimeoutError:
        return {
            "asn": asn,
            "registration": {"status": "stale", "error": "lookup timed out"},
            "prefixes": {"status": "stale", "items": [], "error": "lookup timed out"},
            "neighbors": {"status": "stale", "upstream": [], "downstream": [], "peers": [], "error": "lookup timed out"},
            "route_objects": {"status": "stale", "items": [], "error": "lookup timed out"},
        }


async def investigate_domain(domain: str) -> dict:
    """Resolve DNS records and enrich up to ten apex IPs with existing IP tools."""
    async def lookup_record(record: str) -> tuple[str, dict]:
        name = f"_dmarc.{domain}" if record == "DMARC" else domain
        record_type = "TXT" if record == "DMARC" else record
        try:
            values = await net.resolve(name, record_type)
            return record, {"status": "ok", "values": values}
        except (TimeoutError, RuntimeError) as exc:
            return record, {"status": "stale", "values": [], "error": str(exc)}

    records = await asyncio.gather(
        *(lookup_record(record) for record in _DOMAIN_RECORDS)
    )
    record_results = dict(records)
    ip_values = [
        value
        for record in ("A", "AAAA")
        for value in record_results[record]["values"]
    ]
    unique_ips = list(dict.fromkeys(ip_values))
    selected_ips = unique_ips[:10]

    semaphore = asyncio.Semaphore(4)

    async def investigate_address(ip: str) -> tuple[str, dict]:
        async with semaphore:
            return ip, await investigate_ip_full(ip, partial=True)

    investigations = dict(
        await asyncio.gather(*(investigate_address(ip) for ip in selected_ips))
    )
    txt_values = record_results["TXT"]["values"]
    dmarc_values = record_results["DMARC"]["values"]
    return {
        "domain": domain,
        "records": record_results,
        "spf": [value for value in txt_values if value.lower().startswith("v=spf1")],
        "dmarc": [value for value in dmarc_values if value.lower().startswith("v=dmarc1")],
        "apex_ips": selected_ips,
        "addresses_truncated": len(unique_ips) > len(selected_ips),
        "ip_investigations": investigations,
    }


async def find_ips_by_hostname(hostname: str) -> dict:
    """Find Shodan observations associated with a hostname."""
    return {
        "hostname": hostname,
        "source": await sources.shodan.find_ips_by_hostname(hostname),
    }


def get_config() -> dict:
    """Report configured integrations without exposing API key values."""
    return {
        "providers": {
            "abuseipdb": {
                "configured": bool(config.ABUSEIPDB_API_KEY),
                "available": False,
            },
            "virustotal": {
                "configured": bool(config.VT_API_KEY),
                "available": False,
            },
            "shodan": {
                "configured": bool(config.SHODAN_API_KEY),
                "available": True,
            },
        }
    }
