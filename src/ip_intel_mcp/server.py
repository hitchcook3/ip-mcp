"""MCP tool definitions. Transport: stdio by default, HTTP (SSE) when
INTEL_TRANSPORT=sse — in that case the listener is bound to INTEL_HOST
(127.0.0.1 unless explicitly overridden)."""

import ipaddress
import os
from typing import Any

from pydantic import RootModel
from mcp.server.fastmcp import FastMCP

from . import blocklists, intel

mcp = FastMCP("ip-intel")
ToolOutput = RootModel[dict[str, Any]]


def _validate_ip(ip: str) -> str:
    try:
        return str(ipaddress.ip_address(ip.strip()))
    except ValueError:
        raise ValueError(f"not a valid IP address: {ip!r}")


def _validate_asn(asn: str) -> str:
    value = asn.strip().upper()
    if value.startswith("AS"):
        value = value[2:]
    if (
        not value.isdecimal()
        or len(value) > 10
        or not 1 <= int(value) <= 4_294_967_295
    ):
        raise ValueError(f"not a valid ASN: {asn!r}")
    return f"AS{int(value)}"


def _validate_hostname(hostname: str) -> str:
    value = hostname.strip().rstrip(".")
    try:
        value = value.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError(f"not a valid hostname: {hostname!r}") from exc
    labels = value.split(".")
    if (
        len(value) > 253
        or any(
            not label
            or len(label) > 63
            or label.startswith("-")
            or label.endswith("-")
            or not all(char.isalnum() or char == "-" for char in label)
            for label in labels
        )
    ):
        raise ValueError(f"not a valid hostname: {hostname!r}")
    return value


@mcp.tool()
async def enrich_ip_network(ip: str) -> ToolOutput:
    """Registration and routing data for an IP: ASN, BGP prefix, organization,
    RIR, country (Team Cymru DNS + RDAP + RIPEstat)."""
    return await intel.enrich_ip_network(_validate_ip(ip))


@mcp.tool()
async def check_ip_reputation(ip: str) -> ToolOutput:
    """Reputation flags for an IP: Tor exit, proxy, anonymous, blocklisted,
    Spamhaus DROP/EDROP (cached FireHOL/Spamhaus/Tor lists + Spamhaus ZEN)."""
    return await intel.check_ip_reputation(_validate_ip(ip))


@mcp.tool()
async def get_ip_exposure(ip: str) -> ToolOutput:
    """Attack-surface data for an IP: open ports, hostnames, CVEs (Shodan
    InternetDB), reverse DNS, and Tor relay metadata (Onionoo)."""
    return await intel.get_ip_exposure(_validate_ip(ip))


@mcp.tool()
async def investigate_ip_full(ip: str, partial: bool = True) -> ToolOutput:
    """Complete IP intelligence dossier: network + reputation + exposure,
    gathered concurrently, with a bounded wait. Set partial=false to raise on
    timeout instead of returning completed sections plus stale markers."""
    return await intel.investigate_ip_full(_validate_ip(ip), partial=partial)


@mcp.tool()
async def refresh_blocklists() -> ToolOutput:
    """Force a reload of the cached blocklists (FireHOL, Tor exits, Spamhaus
    DROP) and return their current status."""
    return await blocklists.store.refresh()


@mcp.tool()
async def list_asn_resources(asn: str) -> ToolOutput:
    """ASN registration, announced IPv4/IPv6 prefixes, and upstream/downstream/peer ASNs."""
    return await intel.list_asn_resources(_validate_asn(asn))


@mcp.tool()
async def investigate_domain(domain: str) -> ToolOutput:
    """Resolve DNS records and enrich apex IPs with the existing IP intelligence tools."""
    return await intel.investigate_domain(_validate_hostname(domain))


@mcp.tool()
async def find_ips_by_hostname(hostname: str) -> ToolOutput:
    """Find Shodan observations for a hostname; requires SHODAN_API_KEY."""
    return await intel.find_ips_by_hostname(_validate_hostname(hostname))


@mcp.tool(name="config")
def config_tool() -> ToolOutput:
    """Show which optional API-key integrations are configured, never their values."""
    return intel.get_config()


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
