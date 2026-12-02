"""Certificate Transparency observations from crt.sh."""

import httpx

from .. import net

_ENDPOINT = "https://crt.sh/"


async def lookup(domain: str, limit: int = 50) -> dict:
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
        return {"status": "stale", "error": "crt.sh response has an invalid shape", "subdomains": []}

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
