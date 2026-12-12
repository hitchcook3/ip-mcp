"""Composition layer for the intelligence tools exposed by the MCP server."""

import asyncio
import ipaddress
import time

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


def _classification(ip: str) -> dict:
    address = ipaddress.ip_address(ip)
    return {
        "type": "global" if address.is_global else "non_routable",
        "is_global": address.is_global,
    }


def _skipped_source(reason: str = "non-global address") -> dict:
    return {"status": "skipped", "error": reason}


async def enrich_ip_network(ip: str) -> dict:
    """Who owns and routes this IP: Cymru + RDAP + RIPEstat (overview,
    geolocation, abuse contact)."""
    classification = _classification(ip)
    if not classification["is_global"]:
        return {
            "ip": ip,
            "classification": classification,
            "cymru": _skipped_source(),
            "rdap": _skipped_source(),
            "ripestat": _skipped_source(),
            "geolocation": _skipped_source(),
            "abuse": _skipped_source(),
        }

    async def lookup_source(name: str, lookup) -> tuple[str, dict]:
        result = await ttl.call(f"{name}:{ip}", lambda: lookup(ip))
        return name, _source_result(result)

    results = await asyncio.gather(
        lookup_source("cymru", sources.cymru.lookup),
        lookup_source("rdap", sources.rdap.lookup),
        lookup_source("ripestat", sources.ripestat.lookup),
        lookup_source("geolocation", sources.ripestat.geoloc),
        lookup_source("abuse", sources.ripestat.abuse_contact),
    )
    return {"ip": ip, "classification": classification, **dict(results)}


async def check_ip_reputation(ip: str) -> dict:
    """Behavioral flags from cached blocklists and live multi-zone DNSBLs."""
    classification = _classification(ip)
    if classification["is_global"]:
        await blocklists.store.ensure_loaded()
    b = blocklists.store
    local_hits = b.lookup(ip)
    if classification["is_global"]:
        zones = _source_result(await ttl.call(f"dnsbl:{ip}", lambda: sources.dnsbl.lookup(ip)))
    else:
        zones = _skipped_source()

    return {
        "ip": ip,
        "classification": classification,
        "blocklists": {
            **b.status(),
            "matched": local_hits or None,
        },
        "is_bogon": (not classification["is_global"]) or b.is_bogon(ip),
        "is_tor_exit": b.any_list(ip, blocklists.TOR_LISTS),
        "is_proxy": b.any_list(ip, blocklists.PROXY_LISTS),
        "is_anonymous": b.any_list(ip, blocklists.TOR_LISTS | blocklists.PROXY_LISTS),
        "is_drop_listed": b.any_list(ip, blocklists.DROP_LISTS),
        "is_blocklisted": b.any_list(ip, blocklists.BLOCK_LISTS),
        "is_botnet_c2": b.any_list(ip, blocklists.C2_LISTS),
        "is_compromised": b.any_list(ip, blocklists.COMPROMISED_LISTS),
        "is_attacker": b.any_list(ip, blocklists.ATTACKER_LISTS),
        "is_spam_source": b.any_list(ip, blocklists.SPAM_LISTS),
        "dnsbl": zones,
        "spamhaus_zen": zones.get("spamhaus_zen", zones) if isinstance(zones, dict) else zones,
        "matched_lists": local_hits or None,
    }


async def get_ip_exposure(ip: str) -> dict:
    """What this IP exposes: Shodan InternetDB + FCrDNS + Tor Onionoo."""
    classification = _classification(ip)
    if not classification["is_global"]:
        return {
            "ip": ip,
            "classification": classification,
            "internetdb": _skipped_source(),
            "ptr": _skipped_source(),
            "tor_relay": _skipped_source(),
        }

    async def lookup_source(name: str, lookup) -> tuple[str, dict]:
        result = await ttl.call(f"{name}:{ip}", lambda: lookup(ip))
        return name, _source_result(result)

    results = await asyncio.gather(
        lookup_source("internetdb", sources.shodan_internetdb.lookup),
        lookup_source("ptr", sources.ptr.lookup),
        lookup_source("tor_relay", sources.onionoo.lookup),
    )
    return {"ip": ip, "classification": classification, **dict(results)}


async def investigate_ip_full(ip: str, partial: bool = True) -> dict:
    """Run all three dossiers concurrently, bounded by the configured timeout."""
    classification = _classification(ip)
    if not classification["is_global"]:
        return {
            "ip": ip,
            "classification": classification,
            "network": await enrich_ip_network(ip),
            "reputation": await check_ip_reputation(ip),
            "exposure": await get_ip_exposure(ip),
            "partial": False,
        }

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

    return {
        "ip": ip,
        "classification": classification,
        **results,
        "partial": bool(pending),
    }


async def list_asn_resources(asn: str) -> dict:
    """Return ASN registration, routes, BGP neighbors, and PeeringDB presence."""
    tasks = {
        "ripe": asyncio.create_task(
            ttl.call(f"asn:{asn}", lambda: sources.ripe_asn.lookup(asn))
        ),
        "peeringdb": asyncio.create_task(
            ttl.call(f"peeringdb:{asn}", lambda: sources.peeringdb.lookup(asn))
        ),
    }
    done, pending = await asyncio.wait(
        tasks.values(),
        timeout=config.LOOKUP_TIMEOUT,
        return_when=asyncio.ALL_COMPLETED,
    )
    timed_out = f"lookup timed out after {config.LOOKUP_TIMEOUT:g} seconds"
    results = {}
    for name, task in tasks.items():
        if task in done:
            try:
                results[name] = await task
            except Exception as exc:
                results[name] = {"status": "stale", "error": f"{type(exc).__name__}: {exc}"}
        else:
            task.cancel()
            results[name] = {"status": "stale", "error": timed_out}
    if pending:
        await asyncio.gather(*pending, return_exceptions=True)

    ripe = results["ripe"]
    if "asn" not in ripe:
        ripe = {
            "asn": asn,
            "registration": {"status": "stale", "error": ripe.get("error", timed_out)},
            "prefixes": {"status": "stale", "items": [], "error": timed_out},
            "neighbors": {
                "status": "stale",
                "upstream": [],
                "downstream": [],
                "peers": [],
                "error": timed_out,
            },
            "route_objects": {"status": "stale", "items": [], "error": timed_out},
        }
    return {
        **ripe,
        "peeringdb": results["peeringdb"],
        "partial": bool(pending),
    }


async def trace_ip_paths(ip: str) -> dict:
    """Return RIPEstat route-collector AS paths and RPKI validation for an IP."""
    start = time.monotonic()
    classification = _classification(ip)
    if not classification["is_global"]:
        return {
            "ip": ip,
            "classification": classification,
            "looking_glass": _skipped_source(),
            "rpki": _skipped_source(),
        }

    cymru = _source_result(await ttl.call(f"cymru:{ip}", lambda: sources.cymru.lookup(ip)))
    prefix = cymru.get("prefix")
    if not prefix:
        return {
            "ip": ip,
            "classification": classification,
            "prefix_source": cymru,
            "looking_glass": {"status": "stale", "error": "origin prefix unavailable"},
            "rpki": {"status": "stale", "items": [], "error": "origin prefix unavailable"},
        }

    looking_glass_task = ttl.call(
        f"looking-glass:{prefix}",
        lambda: sources.ripe_routing.looking_glass(prefix),
    )
    origins = cymru.get("all_origin_asns") or [cymru.get("asn")]
    origins = list(dict.fromkeys(str(origin).removeprefix("AS") for origin in origins if origin))
    rpki_tasks = [
        ttl.call(
            f"rpki:{prefix}:{origin}",
            lambda origin=origin: sources.ripe_routing.rpki_validation(prefix, origin),
        )
        for origin in origins[:5]
    ]
    tasks = [
        asyncio.create_task(looking_glass_task),
        *(asyncio.create_task(task) for task in rpki_tasks),
    ]
    remaining = max(0, config.LOOKUP_TIMEOUT - (time.monotonic() - start))
    done, pending = await asyncio.wait(
        tasks,
        timeout=remaining,
        return_when=asyncio.ALL_COMPLETED,
    )
    results = []
    for task in tasks:
        if task in done:
            try:
                results.append(await task)
            except Exception as exc:
                results.append({"status": "stale", "error": f"{type(exc).__name__}: {exc}"})
        else:
            task.cancel()
            results.append({
                "status": "stale",
                "error": f"lookup timed out after {config.LOOKUP_TIMEOUT:g} seconds",
            })
    if pending:
        await asyncio.gather(*pending, return_exceptions=True)
    rpki_items = results[1:]
    return {
        "ip": ip,
        "classification": classification,
        "prefix": prefix,
        "looking_glass": results[0],
        "rpki": {
            "status": "stale"
            if not origins or any(item.get("status") != "ok" for item in rpki_items)
            else "ok",
            "items": rpki_items,
            **({"error": "origin ASNs unavailable"} if not origins else {}),
        },
        "partial": bool(pending),
    }


async def triage_ips(ips: list[str]) -> dict:
    """Fast blocklist and Cymru triage for a bounded list of IP addresses."""
    if len(ips) > config.MAX_BULK_IPS:
        raise ValueError(f"triage_ips accepts at most {config.MAX_BULK_IPS} IP addresses")
    if not ips:
        return {
            "results": [],
            "input_count": 0,
            "unique_valid_ip_count": 0,
            "partial": False,
        }

    parsed: list[tuple[str, str | None]] = []
    unique_ips = []
    for raw_ip in ips:
        try:
            normalized = str(ipaddress.ip_address(raw_ip.strip()))
        except ValueError:
            parsed.append((raw_ip, None))
            continue
        parsed.append((raw_ip, normalized))
        if normalized not in unique_ips:
            unique_ips.append(normalized)

    if any(_classification(ip)["is_global"] for ip in unique_ips):
        await blocklists.store.ensure_loaded()
    semaphore = asyncio.Semaphore(10)

    async def lookup_one(ip: str) -> dict:
        async with semaphore:
            classification = _classification(ip)
            if not classification["is_global"]:
                return {
                    "ip": ip,
                    "classification": classification,
                    "cymru": _skipped_source(),
                }
            try:
                result = await ttl.call(
                    f"cymru:{ip}",
                    lambda: sources.cymru.lookup(ip),
                )
                return {
                    "ip": ip,
                    "classification": classification,
                    "cymru": _source_result(result),
                }
            except Exception as exc:
                return {
                    "ip": ip,
                    "classification": classification,
                    "cymru": {
                        "status": "stale",
                        "error": f"{type(exc).__name__}: {exc}",
                    },
                }

    tasks = {ip: asyncio.create_task(lookup_one(ip)) for ip in unique_ips}
    done, pending = await asyncio.wait(
        tasks.values(),
        timeout=config.BULK_LOOKUP_TIMEOUT,
        return_when=asyncio.ALL_COMPLETED,
    )
    results = {}
    for ip, task in tasks.items():
        if task in done:
            results[ip] = await task
        else:
            task.cancel()
            results[ip] = {
                "ip": ip,
                "classification": _classification(ip),
                "cymru": {
                    "status": "stale",
                    "error": f"lookup timed out after {config.BULK_LOOKUP_TIMEOUT:g} seconds",
                },
            }
    if pending:
        await asyncio.gather(*pending, return_exceptions=True)

    output = []
    for raw_ip, normalized in parsed:
        if normalized is None:
            output.append({"input": raw_ip, "status": "invalid", "error": "not a valid IP address"})
            continue
        local_hits = blocklists.store.lookup(normalized)
        item = results[normalized]
        output.append(
            {
                **item,
                "input": raw_ip,
                "blocklists": {
                    "status": blocklists.store.status()["status"],
                    "matched": local_hits or None,
                    "errors": blocklists.store.errors or None,
                    "retry_after": blocklists.store.retry_afters or None,
                },
            }
        )
    return {
        "results": output,
        "input_count": len(ips),
        "unique_valid_ip_count": len(unique_ips),
        "partial": bool(pending),
    }


async def discover_domain_hosts(domain: str, limit: int = 50) -> dict:
    """Discover certificate names and resolve them to current A/AAAA records."""
    if not 1 <= limit <= config.MAX_DOMAIN_DISCOVERY_NAMES:
        raise ValueError(
            f"limit must be between 1 and {config.MAX_DOMAIN_DISCOVERY_NAMES}"
        )
    start = time.monotonic()
    ct = await ttl.call(
        f"crtsh:{domain}:{limit}",
        lambda: sources.crtsh.lookup(domain, limit=limit),
    )
    if not ct.get("subdomains"):
        return {
            "domain": domain,
            "certificate_transparency": ct,
            "hosts": [],
            "partial": ct.get("status") != "ok",
        }

    names = [entry["hostname"] for entry in ct["subdomains"]]
    if not names:
        return {
            "domain": domain,
            "certificate_transparency": ct,
            "hosts": [],
            "partial": ct["status"] != "ok",
        }
    semaphore = asyncio.Semaphore(10)

    async def resolve_host(name: str) -> tuple[str, dict]:
        async with semaphore:
            try:
                answers = await asyncio.gather(
                    net.resolve(name, "A"),
                    net.resolve(name, "AAAA"),
                    return_exceptions=True,
                )
                values = []
                errors = []
                for result in answers:
                    if isinstance(result, asyncio.CancelledError):
                        raise result
                    if isinstance(result, Exception):
                        errors.append(str(result))
                    else:
                        values.extend(result)
                return name, {
                    "status": "stale" if errors else "ok",
                    "ips": list(dict.fromkeys(values)),
                    "classification": {
                        ip: _classification(ip)["type"] for ip in dict.fromkeys(values)
                    },
                    **({"error": "; ".join(errors)} if errors else {}),
                }
            except Exception as exc:
                return name, {
                    "status": "stale",
                    "ips": [],
                    "error": f"{type(exc).__name__}: {exc}",
                }

    tasks = {name: asyncio.create_task(resolve_host(name)) for name in names}
    remaining = max(0, config.DOMAIN_DISCOVERY_TIMEOUT - (time.monotonic() - start))
    done, pending = await asyncio.wait(
        tasks.values(),
        timeout=remaining,
        return_when=asyncio.ALL_COMPLETED,
    )
    resolved = {}
    for name, task in tasks.items():
        if task in done:
            key, value = await task
            resolved[key] = value
        else:
            task.cancel()
            resolved[name] = {
                "status": "stale",
                "ips": [],
                "error": f"DNS lookup timed out after {config.DOMAIN_DISCOVERY_TIMEOUT:g} seconds",
            }
    if pending:
        await asyncio.gather(*pending, return_exceptions=True)
    return {
        "domain": domain,
        "certificate_transparency": ct,
        "hosts": [
            {"hostname": name, **resolved[name]}
            for name in names
        ],
        "partial": bool(pending) or ct["status"] != "ok",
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
    public_dns_resolvers = {
        "8.8.8.8",
        "8.8.4.4",
        "1.1.1.1",
        "1.0.0.1",
        "9.9.9.9",
        "149.112.112.112",
        "208.67.222.222",
        "208.67.220.220",
        "2001:4860:4860::8888",
        "2606:4700:4700::1111",
    }
    configured_dns = config.DNS_SERVERS or [
        str(server) for server in net.resolver().nameservers
    ]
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
        },
        "spamhaus_zen": {
            "configured_dns_servers": configured_dns,
            "public_resolver_warning": bool(
                public_dns_resolvers.intersection(configured_dns)
            ),
        },
    }
