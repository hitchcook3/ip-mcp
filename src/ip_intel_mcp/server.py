"""MCP tool definitions. Transport: stdio by default, HTTP (SSE) when
INTEL_TRANSPORT=sse — in that case the listener is bound to INTEL_HOST
(127.0.0.1 unless explicitly overridden)."""

import ipaddress
import json
import os

from mcp.server.fastmcp import FastMCP

from . import blocklists, intel

mcp = FastMCP("ip-intel")


def _validate_ip(ip: str) -> str:
    try:
        return str(ipaddress.ip_address(ip.strip()))
    except ValueError:
        raise ValueError(f"not a valid IP address: {ip!r}")


@mcp.tool()
async def enrich_ip_network(ip: str) -> str:
    """Registration and routing data for an IP: ASN, BGP prefix, organization,
    RIR, country (Team Cymru DNS + RDAP + RIPEstat)."""
    return json.dumps(await intel.enrich_ip_network(_validate_ip(ip)), indent=2)


@mcp.tool()
async def check_ip_reputation(ip: str) -> str:
    """Reputation flags for an IP: Tor exit, proxy, anonymous, blocklisted,
    Spamhaus DROP/EDROP (cached FireHOL/Spamhaus/Tor lists + Spamhaus ZEN)."""
    return json.dumps(await intel.check_ip_reputation(_validate_ip(ip)), indent=2)


@mcp.tool()
async def get_ip_exposure(ip: str) -> str:
    """Attack-surface data for an IP: open ports, hostnames, CVEs (Shodan
    InternetDB), reverse DNS, and Tor relay metadata (Onionoo)."""
    return json.dumps(await intel.get_ip_exposure(_validate_ip(ip)), indent=2)


@mcp.tool()
async def investigate_ip_full(ip: str) -> str:
    """Complete IP intelligence dossier: network + reputation + exposure,
    all gathered concurrently. Use for a first deep-dive on an IP."""
    return json.dumps(await intel.investigate_ip_full(_validate_ip(ip)), indent=2)


@mcp.tool()
async def refresh_blocklists() -> str:
    """Force a reload of the cached blocklists (FireHOL, Tor exits, Spamhaus
    DROP) and return their current status."""
    return json.dumps(await blocklists.store.refresh(), indent=2)


def main() -> None:
    transport = os.environ.get("INTEL_TRANSPORT", "stdio").strip().lower()
    if transport in ("sse", "streamable-http"):
        mcp.settings.host = os.environ.get("INTEL_HOST", "127.0.0.1")
        mcp.settings.port = int(os.environ.get("INTEL_PORT", "8000"))
        mcp.run(transport)
    else:
        mcp.run()


if __name__ == "__main__":
    main()
