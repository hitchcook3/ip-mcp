import os
from pathlib import Path


def _int_env(name: str, default: int) -> int:
    try:
        return int(os.environ[name])
    except (KeyError, ValueError):
        return default


HTTP_TIMEOUT = float(os.environ.get("INTEL_HTTP_TIMEOUT", "12"))
DNS_TIMEOUT = float(os.environ.get("INTEL_DNS_TIMEOUT", "5"))

_CACHE_TTL_SECONDS = _int_env("INTEL_CACHE_TTL_SECONDS", 900)
BLOCKLIST_REFRESH_SECONDS = _int_env("INTEL_BLOCKLIST_REFRESH_HOURS", 6) * 3600

DNS_SERVERS = [
    s.strip()
    for s in os.environ.get("INTEL_DNS_SERVERS", "").split(",")
    if s.strip()
]

HTTP_HEADERS = {"User-Agent": os.environ.get("INTEL_USER_AGENT", "ip-intel-mcp/0.1")}


def cache_dir() -> Path:
    return Path(os.environ.get("INTEL_CACHE_DIR", Path.home() / ".cache" / "ip-intel-mcp"))
