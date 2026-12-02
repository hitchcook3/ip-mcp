"""Shared HTTP and DNS helpers used by every intelligence source."""

import ipaddress
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Any

import dns.asyncresolver
import dns.exception
import dns.resolver
import httpx

from . import config


class NotFound(Exception):
    """Authoritative negative answer (NXDOMAIN / no record)."""


_http: httpx.AsyncClient | None = None
_resolver: dns.asyncresolver.Resolver | None = None


def http() -> httpx.AsyncClient:
    global _http
    if _http is None:
        _http = httpx.AsyncClient(
            follow_redirects=True,
            timeout=config.HTTP_TIMEOUT,
            headers=config.HTTP_HEADERS,
        )
    return _http


def resolver() -> dns.asyncresolver.Resolver:
    global _resolver
    if _resolver is None:
        _resolver = dns.asyncresolver.Resolver(configure=not config.DNS_SERVERS)
        if config.DNS_SERVERS:
            _resolver.nameservers = config.DNS_SERVERS
    return _resolver


async def get_json(url: str, params: dict[str, Any] | None = None) -> Any:
    resp = await http().get(url, params=params)
    resp.raise_for_status()
    return resp.json()


async def get_text(url: str) -> str:
    resp = await http().get(url)
    resp.raise_for_status()
    return resp.text


def retry_after(response: httpx.Response) -> int | None:
    """Return Retry-After as seconds when an upstream supplies it."""
    value = response.headers.get("Retry-After")
    if not value:
        return None
    try:
        return max(0, int(value))
    except ValueError:
        try:
            retry_at = parsedate_to_datetime(value)
            if retry_at.tzinfo is None:
                retry_at = retry_at.replace(tzinfo=timezone.utc)
            return max(0, int((retry_at - datetime.now(timezone.utc)).total_seconds()))
        except (TypeError, ValueError, OverflowError):
            return None


async def resolve(name: str, rtype: str) -> list[str]:
    """Resolve DNS records, returning a list of strings.

    Returns [] on an authoritative negative answer; transient failures
    (timeouts, servfail) raise so callers can report "unknown" upstream.
    """
    try:
        answer = await resolver().resolve(name, rtype, lifetime=config.DNS_TIMEOUT)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []
    except dns.resolver.LifetimeTimeout as exc:
        raise TimeoutError(str(exc)) from exc
    except dns.exception.DNSException as exc:
        raise RuntimeError(f"DNS failure for {name}: {exc}") from exc

    out = []
    for item in answer:
        if rtype == "TXT":
            out.append(b"".join(item.strings).decode("utf-8", "replace"))
        else:
            out.append(item.to_text())
    return out


def reverse_name(ip: str, zone: str) -> str:
    """Build a reverse-DNS query name for IPv4 or IPv6 (e.g. in-addr.arpa)."""
    addr = ipaddress.ip_address(ip)
    labels = (
        reversed(addr.exploded.replace(":", "").replace(".", ""))
        if addr.version == 6
        else reversed(addr.exploded.split("."))
    )
    return ".".join(labels) + zone
