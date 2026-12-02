"""Certificate Transparency observations from crt.sh."""

import asyncio
import json
import os
import time

import httpx
import psycopg

from .. import config, net

_ENDPOINT = "https://crt.sh/"
_POSTGRES_CONNINFO = os.environ.get(
    "INTEL_CRTSH_POSTGRES_CONNINFO",
    "host=crt.sh port=5432 dbname=certwatch user=guest connect_timeout=2",
)
_POSTGRES_TIMEOUT = 15.0
_POSTGRES_COOLDOWN = 30.0
_postgres_lock = asyncio.Lock()
_postgres_cooldown_until = 0.0


async def _lookup_postgres(domain: str) -> list:
    async with await psycopg.AsyncConnection.connect(
        _POSTGRES_CONNINFO,
        connect_timeout=2,
        autocommit=True,
    ) as connection:
        async with connection.cursor() as cursor:
            await cursor.execute(
                "SELECT public.web_apis(%s, %s::text[], %s::text[])",
                ("", ["q", "output"], [f"%.{domain}", "json"]),
            )
            row = await cursor.fetchone()

    if not row or row[0] is None:
        raise ValueError("crt.sh PostgreSQL returned no response")
    payload = row[0]
    if isinstance(payload, memoryview):
        payload = payload.tobytes()
    if isinstance(payload, bytes):
        payload = payload.decode("utf-8")
    if not isinstance(payload, str):
        raise ValueError("crt.sh PostgreSQL returned an invalid response type")

    header_end = "[END_HEADERS]\n"
    if payload.startswith("[BEGIN_HEADERS]\n"):
        position = payload.find(header_end)
        if position < 0:
            raise ValueError("crt.sh PostgreSQL returned malformed response headers")
        payload = payload[position + len(header_end) :]

    certificates = json.loads(payload)
    if not isinstance(certificates, list):
        raise ValueError("crt.sh PostgreSQL returned an invalid JSON shape")
    return certificates


async def _lookup_http(domain: str) -> list | dict:
    try:
        response = await net.http().get(
            _ENDPOINT,
            params={"q": f"%.{domain}", "output": "json"},
        )
    except httpx.HTTPError as exc:
        return {
            "status": "stale",
            "error": f"crt.sh request failed: {type(exc).__name__}",
            "subdomains": [],
        }
    if response.status_code != 200:
        return {
            "status": "http-404" if response.status_code == 404 else "stale",
            "error": f"crt.sh HTTP {response.status_code}",
            "retry_after": net.retry_after(response),
            "subdomains": [],
        }
    try:
        certificates = response.json()
    except ValueError as exc:
        return {
            "status": "stale",
            "error": f"crt.sh returned invalid JSON: {exc}",
            "subdomains": [],
        }
    if not isinstance(certificates, list):
        return {
            "status": "stale",
            "error": "crt.sh response has an invalid shape",
            "subdomains": [],
        }
    return certificates


def _normalize(certificates: list, domain: str, limit: int, source: str) -> dict:
    by_name: dict[str, list[dict]] = {}
    malformed_records = 0
    suffix = f".{domain}"
    for certificate in certificates:
        if not isinstance(certificate, dict):
            malformed_records += 1
            continue
        raw_names = certificate.get("name_value", "")
        if not isinstance(raw_names, str):
            malformed_records += 1
            continue
        for raw_name in raw_names.splitlines():
            name = raw_name.strip().rstrip(".").lower()
            if name.startswith("*."):
                name = name[2:]
            try:
                name = name.encode("idna").decode("ascii")
            except UnicodeError:
                malformed_records += 1
                continue
            labels = name.split(".")
            if any(
                not label
                or len(label) > 63
                or label.startswith("-")
                or label.endswith("-")
                or not all(char.isalnum() or char == "-" for char in label)
                for label in labels
            ):
                malformed_records += 1
                continue
            if name != domain and not name.endswith(suffix):
                continue
            by_name.setdefault(name, []).append(
                {
                    "id": certificate.get("id"),
                    "issuer": certificate.get("issuer_name"),
                    "not_before": certificate.get("not_before"),
                    "not_after": certificate.get("not_after"),
                }
            )

    names = sorted(by_name)
    selected = names[:limit]
    return {
        "status": "stale" if malformed_records else "ok",
        "source": source,
        "certificate_count": len(certificates),
        "subdomains": [
            {
                "hostname": name,
                "certificates": by_name[name][:3],
                "certificates_truncated": len(by_name[name]) > 3,
            }
            for name in selected
        ],
        "truncated": len(names) > len(selected),
        **(
            {"error": f"ignored {malformed_records} malformed certificate name entries"}
            if malformed_records
            else {}
        ),
    }


async def lookup(domain: str, limit: int = 50) -> dict:
    global _postgres_cooldown_until

    started = time.monotonic()
    postgres_error = None
    try:
        if time.monotonic() < _postgres_cooldown_until:
            raise RuntimeError("PostgreSQL backend is cooling down after a recent failure")
        if _postgres_lock.locked():
            raise RuntimeError("PostgreSQL backend already has an active lookup")
        async with _postgres_lock:
            certificates = await asyncio.wait_for(
                _lookup_postgres(domain),
                timeout=_POSTGRES_TIMEOUT,
            )
        _postgres_cooldown_until = 0.0
        return _normalize(certificates, domain, limit, "postgres")
    except Exception as exc:
        _postgres_cooldown_until = time.monotonic() + _POSTGRES_COOLDOWN
        postgres_error = f"{type(exc).__name__}: {exc}"

    remaining = (
        _POSTGRES_TIMEOUT + config.HTTP_TIMEOUT - (time.monotonic() - started)
    )
    if remaining <= 0:
        return {
            "status": "stale",
            "source": "unavailable",
            "error": "crt.sh PostgreSQL failed and no time remained for HTTP fallback",
            "postgres_error": postgres_error,
            "subdomains": [],
        }
    try:
        http_result = await asyncio.wait_for(
            _lookup_http(domain),
            timeout=remaining,
        )
    except (TimeoutError, httpx.HTTPError) as exc:
        return {
            "status": "stale",
            "source": "unavailable",
            "error": f"crt.sh HTTP fallback failed: {type(exc).__name__}",
            "postgres_error": postgres_error,
            "subdomains": [],
        }

    if isinstance(http_result, dict):
        return {
            **http_result,
            "source": "http_fallback",
            "postgres_error": postgres_error,
        }
    return {
        **_normalize(http_result, domain, limit, "http_fallback"),
        "postgres_error": postgres_error,
    }
