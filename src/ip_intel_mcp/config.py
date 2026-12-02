import os
from pathlib import Path


def _int_env(name: str, default: int) -> int:
    try:
        return int(os.environ[name])
    except (KeyError, ValueError):
        return default


HTTP_TIMEOUT = float(os.environ.get("INTEL_HTTP_TIMEOUT", "5"))
DNS_TIMEOUT = float(os.environ.get("INTEL_DNS_TIMEOUT", "5"))
LOOKUP_TIMEOUT = float(os.environ.get("INTEL_LOOKUP_TIMEOUT", "5"))
BULK_LOOKUP_TIMEOUT = float(os.environ.get("INTEL_BULK_LOOKUP_TIMEOUT", "10"))
DOMAIN_DISCOVERY_TIMEOUT = float(os.environ.get("INTEL_DOMAIN_DISCOVERY_TIMEOUT", "15"))
MAX_BULK_IPS = 50
MAX_DOMAIN_DISCOVERY_NAMES = 50

ABUSEIPDB_API_KEY = os.environ.get("ABUSEIPDB_API_KEY")
VT_API_KEY = os.environ.get("VT_API_KEY")
SHODAN_API_KEY = os.environ.get("SHODAN_API_KEY")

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
