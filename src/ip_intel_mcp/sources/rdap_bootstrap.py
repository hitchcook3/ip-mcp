"""Cached IANA RDAP bootstrap data for direct RIR queries."""

import asyncio
import ipaddress
import json
import logging
import os
import time
from pathlib import Path
from urllib.parse import urlparse

import httpx

from .. import config, net

_ENDPOINT = "https://data.iana.org/rdap"
_FILES = {"ipv4": "ipv4.json", "ipv6": "ipv6.json", "autnum": "asn.json"}
_CACHE_TTL = int(os.environ.get("INTEL_RDAP_BOOTSTRAP_TTL_SECONDS", "86400"))
_memory: dict[str, tuple[float, dict]] = {}
_locks = {kind: asyncio.Lock() for kind in _FILES}
_logger = logging.getLogger(__name__)


def _cache_path(kind: str) -> Path:
    return config.cache_dir() / "rdap-bootstrap" / _FILES[kind]


def _read_cache(kind: str) -> tuple[dict | None, float | None]:
    path = _cache_path(kind)
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None, None
    except (OSError, ValueError) as exc:
        raise RuntimeError(f"invalid cached IANA RDAP bootstrap {path.name}: {exc}") from exc
    if not isinstance(payload, dict) or not isinstance(payload.get("services"), list):
        raise RuntimeError(f"invalid cached IANA RDAP bootstrap schema: {path.name}")
    return payload, path.stat().st_mtime


async def _load(kind: str) -> dict:
    cached = _memory.get(kind)
    now = time.monotonic()
    if cached and cached[0] > now:
        return cached[1]

    async with _locks[kind]:
        cached = _memory.get(kind)
        now = time.monotonic()
        if cached and cached[0] > now:
            return cached[1]

        cache_error = None
        try:
            payload, modified = _read_cache(kind)
        except (OSError, RuntimeError) as exc:
            payload, modified = None, None
            cache_error = str(exc)
        if payload and modified and time.time() - modified < _CACHE_TTL:
            result = {"status": "ok", "data": payload}
            _memory[kind] = (now + _CACHE_TTL, result)
            return result

        try:
            data = await net.get_json(f"{_ENDPOINT}/{_FILES[kind]}")
        except (httpx.HTTPError, ValueError) as exc:
            if payload:
                result = {
                    "status": "stale",
                    "data": payload,
                    "error": f"IANA bootstrap refresh failed: {type(exc).__name__}",
                    "retry_after": net.retry_after(exc.response)
                    if isinstance(exc, httpx.HTTPStatusError)
                    else None,
                }
                _memory[kind] = (now + min(_CACHE_TTL, 3600), result)
                return result
            return {
                "status": "stale",
                "data": None,
                "error": "; ".join(
                    part
                    for part in (
                        cache_error,
                        f"IANA bootstrap lookup failed: {type(exc).__name__}",
                    )
                    if part
                ),
                "retry_after": net.retry_after(exc.response)
                if isinstance(exc, httpx.HTTPStatusError)
                else None,
            }

        if not isinstance(data, dict) or not isinstance(data.get("services"), list):
            return {
                "status": "stale",
                "data": None,
                "error": "IANA returned an invalid RDAP bootstrap document",
            }
        result = {"status": "ok", "data": data}
        try:
            path = _cache_path(kind)
            path.parent.mkdir(parents=True, exist_ok=True)
            temporary = path.with_suffix(f".{os.getpid()}.tmp")
            temporary.write_text(json.dumps(data), encoding="utf-8")
            os.replace(temporary, path)
        except OSError as exc:
            result["cache_error"] = f"could not persist IANA bootstrap cache: {exc}"
        _memory[kind] = (time.monotonic() + _CACHE_TTL, result)
        return result


async def _service(kind: str, resource: str) -> dict:
    result = await _load(kind)
    data = result["data"]
    if data is None:
        return {key: value for key, value in result.items() if key != "data"} | {
            "service": None
        }

    for service_entry in data["services"]:
        if (
            not isinstance(service_entry, list)
            or len(service_entry) != 2
            or not isinstance(service_entry[0], list)
            or not isinstance(service_entry[1], list)
            or not service_entry[1]
        ):
            continue
        ranges, urls = service_entry
        for value in ranges:
            try:
                if not isinstance(value, str) or not isinstance(urls[0], str):
                    continue
                service = None
                if kind in {"ipv4", "ipv6"}:
                    if ipaddress.ip_address(resource) in ipaddress.ip_network(value):
                        service = urls[0]
                else:
                    start, end = value.split("-", 1)
                    if int(start) <= int(resource) <= int(end):
                        service = urls[0]
                if service:
                    parsed = urlparse(service)
                    if (
                        parsed.scheme == "https"
                        and parsed.hostname
                        and not parsed.username
                        and not parsed.password
                    ):
                        return {**result, "service": service}
            except (ValueError, IndexError):
                continue
    return {**result, "service": None}


async def service_for_ip(ip: str) -> dict:
    address = ipaddress.ip_address(ip)
    return await _service("ipv4" if address.version == 4 else "ipv6", ip)


async def service_for_asn(asn: str) -> dict:
    return await _service("autnum", asn.removeprefix("AS"))


async def warm() -> None:
    async def load(kind: str) -> None:
        try:
            result = await _load(kind)
            if result["status"] != "ok" or result.get("cache_error"):
                _logger.warning("RDAP bootstrap warm-up issue for %s: %s", kind, result)
        except (OSError, RuntimeError) as exc:
            _logger.warning("RDAP bootstrap warm-up failed for %s: %s", kind, exc)

    await asyncio.gather(*(load(kind) for kind in _FILES))
