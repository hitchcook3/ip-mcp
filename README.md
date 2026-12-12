# ip-intel-mcp

Open-data IP intelligence MCP server. No API keys, no paid tiers — every
source is free and machine-readable.

## Tools

| Tool | Sources | Answers |
|---|---|---|
| `enrich_ip_network(ip)` | Team Cymru (DNS), RDAP, RIPEstat (overview + geoloc + abuse-contact-finder) | ASN, org, BGP prefix, RIR, country, city, registration dates, abuse contact |
| `check_ip_reputation(ip)` | Cached blocklists + live DNSBLs (Spamhaus ZEN, SpamCop, UCEPROTECT L1, Barracuda) | Tor exit, proxy, botnet C2, compromised, attacker, spam source, DROP-listed, blocklisted, bogon, matched list names |
| `get_ip_exposure(ip)` | Shodan InternetDB, FCrDNS, Tor Onionoo | Open ports, hostnames, CVEs, CPEs, forward-confirmed reverse DNS, relay nicknames/flags |
| `investigate_ip_full(ip)` | All of the above, concurrently | One unified dossier |
| `refresh_blocklists()` | — | Force blocklist reload, show status |

## Data sources

**Live, stateless (~50–300 ms):**
- **Team Cymru IP-to-ASN** — DNS TXT on `<reversed-ip>.origin.asn.cymru.com` (IPv4 + IPv6)
- **RDAP** — `https://rdap.org/ip/<ip>`, redirected to the authoritative RIR
- **RIPEstat** — `https://stat.ripe.net/data/prefix-overview/data.json`
- **Spamhaus ZEN** — DNSBL via `<reversed-ip>.zen.spamhaus.org` (SBL/XBL/PBL)
- **SpamCop / UCEPROTECT L1 / Barracuda** — additional DNSBL zones, queried concurrently
- **RIPEstat `geoloc` + `abuse-contact-finder`** — IP geolocation (country/city) and verified abuse email
- **Shodan InternetDB** — `https://internetdb.shodan.io/<ip>` (keyless)
- **Tor Onionoo** — `https://onionoo.torproject.org/details?search=<ip>`
- **Reverse DNS with FCrDNS** — PTR plus forward A/AAAA confirmation

**Cached flat files (refreshed every 6 h by default, matched in-memory in <1 ms):**
- FireHOL `level1` / `level2` netsets, `dm_tor` / `et_tor` ipsets, `socks_proxy_7d`
- Tor Project bulk exit list
- Spamhaus DROP / EDROP
- Abuse.ch Feodo Tracker (botnet C2 IPs), Emerging Threats compromised IPs,
  CINS Army attackers, StopForumSpam toxic CIDRs
- IANA special-purpose registries → bogon short-circuit (RFC1918, CGNAT, ...)

## Install

```bash
pip install .            # or: pip install -e ".[test]"
ip-intel-mcp             # MCP stdio server
```

Claude Desktop / any MCP client config:

```json
{
  "mcpServers": {
    "ip-intel": {
      "command": "ip-intel-mcp"
    }
  }
}
```

## Configuration (env vars)

| Variable | Default | Purpose |
|---|---|---|
| `INTEL_DNS_SERVERS` | system resolver | Comma-separated nameservers. **Set this to a local recursive resolver** (Unbound, systemd-resolved) — Spamhaus ZEN returns error codes (127.255.255.x) for queries via 8.8.8.8 / 1.1.1.1 |
| `INTEL_DNS_TIMEOUT` | `5` | DNS query timeout (s) |
| `INTEL_HTTP_TIMEOUT` | `12` | HTTP timeout (s) |
| `INTEL_CACHE_TTL_SECONDS` | `900` | Per-IP response cache (avoids duplicate lookups in one session) |
| `INTEL_BLOCKLIST_REFRESH_HOURS` | `6` | Blocklist refresh interval |
| `INTEL_USER_AGENT` | `ip-intel-mcp/0.1` | HTTP User-Agent |

## Design notes

- **Two data layers.** Stateless protocol queries (DNS/HTTP) run per call;
  multi-megabyte blocklists are downloaded in the background and held in a
  pure-stdlib CIDR interval set (sorted, disjoint segments + `bisect`,
  O(log n) lookup) — no pytricia, no compiled deps.
- **Zero-key hard requirement.** Every source is free and unauthenticated;
  nothing here needs registration.
- **Graceful degradation.** Each source returns `{"error": ...}` instead of
  raising, so a dead endpoint never breaks a dossier.
- **Single-flight TTL cache.** Concurrent calls for the same IP share one
  upstream request.
- **Tor DNSEL is not used** (it answers NXDOMAIN even for known exits); the
  Tor bulk exit list plus FireHOL's `dm_tor`/`et_tor` cover the same ground.
- Onionoo's `search` matches IPv4 at /24 granularity, so results are
  filtered to relays that actually use the exact queried address.

## Docker

```bash
docker build -t ip-intel-mcp .
# Spamhaus needs a non-public-resolver exit: run with your host's local DNS
docker run --dns=192.168.1.1 -i ip-intel-mcp
```

Or with Compose:

```bash
docker compose up -d --build      # build + keep the server container running
docker compose run --rm ip-intel-mcp   # one-off instance for wiring into a client
docker compose down
```

`docker-compose.yml` passes every `INTEL_*` variable through from your shell
or a `.env` file — set `INTEL_DNS_SERVERS` there for the Spamhaus caveat
above.

## Development

```bash
pip install -e ".[test]"
pytest
```

Layout: `config.py` (env), `net.py` (shared HTTP/DNS), `cache.py` (TTL +
single-flight), `sources/` (one module per provider), `blocklists.py`
(download/parse/interval set), `intel.py` (composition), `server.py`
(MCP tools).
