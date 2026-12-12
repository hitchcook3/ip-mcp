"""Periodically cached flat-file blocklists, matched with an in-memory CIDR
interval set (bisect-based, O(log n), pure stdlib — no pytricia needed)."""

import asyncio
import bisect
import collections
import csv
import heapq
import ipaddress
import io
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone

import httpx

from . import config, net

SOURCES = {
    "firehol_level1": "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset",
    "firehol_level2": "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level2.netset",
    "tor_exits": "https://check.torproject.org/torbulkexitlist",
    "dm_tor": "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/dm_tor.ipset",
    "et_tor": "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/et_tor.ipset",
    "socks_proxies": "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/socks_proxy_7d.ipset",
    "spamhaus_drop": "https://www.spamhaus.org/drop/drop.txt",
    "spamhaus_edrop": "https://www.spamhaus.org/drop/edrop.txt",
    "feodo_c2": "https://feodotracker.abuse.ch/downloads/ipblocklist.txt",
    "et_compromised": "https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
    "cins_army": "https://cinsscore.com/list/ci-badguys.txt",
    "sfs_toxic": "https://www.stopforumspam.com/downloads/toxic_ip_cidr.txt",
}

# IANA special-purpose registries: rows with Globally Reachable = False are
# bogons (RFC1918, CGNAT, loopback, ...). Complements ipaddress.is_global.
BOGON_SOURCES = {
    "iana_v4": "https://www.iana.org/assignments/iana-ipv4-special-registry/iana-ipv4-special-registry-1.csv",
    "iana_v6": "https://www.iana.org/assignments/iana-ipv6-special-registry/iana-ipv6-special-registry-1.csv",
}

TOR_LISTS = {"tor_exits", "dm_tor", "et_tor"}
PROXY_LISTS = {"socks_proxies"}
DROP_LISTS = {"spamhaus_drop", "spamhaus_edrop"}
BLOCK_LISTS = {"firehol_level1", "firehol_level2"}
C2_LISTS = {"feodo_c2"}
COMPROMISED_LISTS = {"et_compromised"}
ATTACKER_LISTS = {"cins_army"}
SPAM_LISTS = {"sfs_toxic"}


def parse_cidrs(text: str):
    """Parse .netset / .ipset / DROP / plain-IP list text into networks.

    Handles '#' comments (FireHOL), ';' comments (Spamhaus), bare IPs and
    CIDR blocks; anything else is skipped.
    """
    networks = []
    for line in text.splitlines():
        token = line.split("#")[0].split(";")[0].strip()
        if not token:
            continue
        try:
            networks.append(ipaddress.ip_network(token, strict=False))
        except ValueError:
            continue
    return networks


def parse_bogons(text: str):
    """Parse an IANA special-purpose registry CSV, returning the address
    blocks that are NOT globally reachable (bogon space)."""
    networks = []
    for row in csv.DictReader(io.StringIO(text)):
        block = (row.get("Address Block") or "").strip()
        reachable = (row.get("Globally Reachable") or "").strip().lower()
        if not block or reachable != "false":
            continue
        try:
            networks.append(ipaddress.ip_network(block, strict=False))
        except ValueError:
            continue
    return networks


@dataclass
class CIDRSet:
    """Sorted, merged list of (start, end) integer ranges -> set of labels."""

    _pending: list[tuple[int, int, str]] = field(default_factory=list)
    _starts: list[int] = field(default_factory=list)
    _ends: list[int] = field(default_factory=list)
    _labels: list[set[str]] = field(default_factory=list)

    def add(self, network: ipaddress.ip_network, label: str) -> None:
        self._pending.append(
            (int(network.network_address), int(network.broadcast_address), label)
        )

    def build(self) -> None:
        """Cut all ranges into disjoint elementary segments so each lookup
        returns exactly the labels covering the queried address."""
        ranges = sorted(self._pending)
        self._starts, self._ends, self._labels = [], [], []
        self._pending = []
        points = sorted({p for start, end, _ in ranges for p in (start, end + 1)})
        active: list[tuple[int, str]] = []
        labels_here: collections.Counter[str] = collections.Counter()
        next_range = 0
        for i, point in enumerate(points):
            while next_range < len(ranges) and ranges[next_range][0] <= point:
                _, end, label = ranges[next_range]
                heapq.heappush(active, (end, label))
                labels_here[label] += 1
                next_range += 1
            while active and active[0][0] < point:
                _, label = heapq.heappop(active)
                labels_here[label] -= 1
                if not labels_here[label]:
                    del labels_here[label]
            if i + 1 >= len(points) or points[i + 1] == point:
                continue
            if labels_here:
                self._starts.append(point)
                self._ends.append(points[i + 1] - 1)
                self._labels.append(set(labels_here))

    def lookup(self, ip: str) -> list[str]:
        value = int(ipaddress.ip_address(ip))
        idx = bisect.bisect_right(self._starts, value) - 1
        if idx >= 0 and value <= self._ends[idx]:
            return sorted(self._labels[idx])
        return []


@dataclass
class BlocklistStore:
    refresh_after: float = 0.0
    matchers: dict[str, CIDRSet] = field(default_factory=dict)
    counts: dict[str, int] = field(default_factory=dict)
    errors: dict[str, str] = field(default_factory=dict)
    retry_afters: dict[str, int] = field(default_factory=dict)
    last_refreshed_at: str | None = None
    _refreshing: asyncio.Lock = field(default_factory=asyncio.Lock)
    _refresh_task: asyncio.Task | None = None

    async def ensure_loaded(self) -> None:
        if time.monotonic() < self.refresh_after:
            return
        async with self._refreshing:
            if time.monotonic() < self.refresh_after:
                return
            if self._refresh_task is not None and not self._refresh_task.done():
                return
            if self._refresh_task is not None:
                self._refresh_task.result()
            self._refresh_task = asyncio.create_task(self.refresh())

    async def refresh(self) -> dict:
        async def fetch_one(name: str, url: str) -> tuple[str, str | None, str | None, int | None]:
            try:
                return name, await net.get_text(url), None, None
            except httpx.HTTPStatusError as exc:
                return (
                    name,
                    None,
                    f"HTTP {exc.response.status_code}",
                    net.retry_after(exc.response),
                )
            except Exception as exc:
                return name, None, f"{type(exc).__name__}: {exc}", None

        async with self._refreshing:
            results = await asyncio.gather(*(fetch_one(n, u) for n, u in SOURCES.items()))
            bogon_results = await asyncio.gather(
                *(fetch_one(n, u) for n, u in BOGON_SOURCES.items())
            )
            matchers, counts, errors, retry_afters = {}, {}, {}, {}
            for name, text, error, retry_after in results:
                if error is not None:
                    errors[name] = error
                    if retry_after is not None:
                        retry_afters[name] = retry_after
                    continue
                assert text is not None
                cidr_set = CIDRSet()
                for network in parse_cidrs(text):
                    cidr_set.add(network, name)
                cidr_set.build()
                matchers[name] = cidr_set
                counts[name] = len(cidr_set._starts)
            bogon_set = CIDRSet()
            for name, text, error, retry_after in bogon_results:
                if error is not None:
                    errors[name] = error
                    if retry_after is not None:
                        retry_afters[name] = retry_after
                    continue
                assert text is not None
                for network in parse_bogons(text):
                    bogon_set.add(network, "bogons")
            bogon_set.build()
            matchers["bogons"] = bogon_set
            counts["bogons"] = len(bogon_set._starts)
            self.matchers, self.counts, self.errors = matchers, counts, errors
            self.retry_afters = retry_afters
            self.refresh_after = time.monotonic() + config.BLOCKLIST_REFRESH_SECONDS
            self.last_refreshed_at = datetime.now(timezone.utc).isoformat()
            return self.status()

    def lookup(self, ip: str) -> dict[str, list[str]]:
        hits = {}
        for name, cidr_set in self.matchers.items():
            matched = cidr_set.lookup(ip)
            if matched:
                hits[name] = matched
        return hits

    def any_list(self, ip: str, names: set[str]) -> bool:
        return any(name in self.matchers and self.matchers[name].lookup(ip) for name in names)

    def is_bogon(self, ip: str) -> bool:
        return self.any_list(ip, {"bogons"})

    def status(self) -> dict:
        return {
            "status": "stale" if self.errors or not self.matchers else "ok",
            "loaded": bool(self.matchers),
            "refreshing": bool(self._refresh_task and not self._refresh_task.done()),
            "last_refreshed_at": self.last_refreshed_at,
            "lists": {
                n: {
                    "status": "stale" if n in self.errors else "ok",
                    "networks": self.counts.get(n, 0),
                    "error": self.errors.get(n),
                    "retry_after": self.retry_afters.get(n),
                }
                for n in (*SOURCES, "bogons")
            },
            "errors": self.errors or None,
            "retry_after": self.retry_afters or None,
            "refresh_seconds": config.BLOCKLIST_REFRESH_SECONDS,
        }


store = BlocklistStore()
