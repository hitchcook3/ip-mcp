# ip-intel-mcp

Open-data IP intelligence MCP server. Core IP tools use free sources without
API keys. Optional hostname search can use Shodan when an API key is configured.

## Tools

| Tool | Sources | Answers |
|---|---|---|
| `enrich_ip_network(ip)` | Team Cymru (DNS), RDAP, RIPEstat | ASN, org, BGP prefix, RIR, country, registration dates, abuse contact |
| `check_ip_reputation(ip)` | Cached blocklists + Spamhaus ZEN (DNS) | Tor exit, proxy, anonymous, DROP-listed, blocklisted, matched list names |
| `get_ip_exposure(ip)` | Shodan InternetDB, reverse DNS, Tor Onionoo | Open ports, hostnames, CVEs, CPEs, relay nicknames/flags |
| `investigate_ip_full(ip)` | All of the above, concurrently | One unified dossier |
| `refresh_blocklists()` | — | Force blocklist reload, show status |
| `list_asn_resources(asn)` | RDAP, RIPEstat, RIPE Database | ASN registration, announced prefixes, IRR route objects, upstream/downstream/peer ASNs |
| `investigate_domain(domain)` | DNS + existing IP tools | A/AAAA, NS, MX, SOA, SPF, DMARC, and apex IP dossiers |
| `find_ips_by_hostname(hostname)` | Shodan Search API | IP observations associated with a hostname |
| `config` | Environment | Whether optional API-key integrations are configured |

Tool results advertise an output schema and include structured JSON
(`structuredContent`). FastMCP also supplies a compatibility text block; clients
should read the structured object directly rather than parse JSON from text.
Network sources include a `status`:
`ok` means a fresh successful response (including a valid no-data result),
`http-404` means the upstream returned 404, and `stale` means a fresh result
could not be obtained. When supplied by an upstream, `retry_after` reports
the number of seconds to wait before retrying.

`investigate_ip_full` has a five-second overall wait by default
(`INTEL_LOOKUP_TIMEOUT`). Its `partial` argument defaults to `true`: if the
wait expires, completed sections are returned and unfinished sections are
marked `stale`. Set `partial=false` to raise a timeout error instead.
`investigate_domain` investigates at most ten distinct apex IPs, with four
IP dossiers in flight at a time; `addresses_truncated` indicates when more
addresses were found.
`list_asn_resources` combines current RIPEstat announcements, RIPE Database
route objects, and RDAP registration. Announced/IRR prefixes are not a
guarantee of every address range delegated to an organization.

## Data sources

**Live, stateless (bounded by configured HTTP/DNS timeouts):**
- **Team Cymru IP-to-ASN** — DNS TXT on `<reversed-ip>.origin.asn.cymru.com` (IPv4 + IPv6)
- **RDAP** — `https://rdap.org/ip/<ip>`, redirected to the authoritative RIR
- **RIPEstat** — `https://stat.ripe.net/data/prefix-overview/data.json`
- **Spamhaus ZEN** — DNSBL via `<reversed-ip>.zen.spamhaus.org` (SBL/XBL/PBL)
- **Shodan InternetDB** — `https://internetdb.shodan.io/<ip>` (keyless)
- **Tor Onionoo** — `https://onionoo.torproject.org/details?search=<ip>`
- **RIPEstat ASN data** — registration and announced-prefix/neighbor data
- **RIPE Database** — route/route6 objects registered with origin ASNs
- **Shodan Search API** — hostname search, only when `SHODAN_API_KEY` is set

**Cached flat files (refreshed every 6 h by default, matched in-memory in <1 ms):**
- FireHOL `level1` / `level2` netsets, `dm_tor` / `et_tor` ipsets, `socks_proxy_7d`
- Tor Project bulk exit list
- Spamhaus DROP / EDROP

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
| `INTEL_TRANSPORT` | `stdio` | `stdio` (MCP client launches the process), `sse` (HTTP at `/sse`), or `streamable-http` (HTTP at `/mcp`) |
| `INTEL_HOST` | `127.0.0.1` | HTTP bind address — keep localhost unless you intend to expose it |
| `INTEL_PORT` | `8000` | HTTP port |
| `INTEL_DNS_SERVERS` | system resolver | Comma-separated nameservers. **Set this to a local recursive resolver** (Unbound, systemd-resolved) — Spamhaus ZEN returns error codes (127.255.255.x) for queries via 8.8.8.8 / 1.1.1.1 |
| `INTEL_DNS_TIMEOUT` | `5` | DNS query timeout (s) |
| `INTEL_HTTP_TIMEOUT` | `5` | Per-request HTTP timeout (s) |
| `INTEL_LOOKUP_TIMEOUT` | `5` | Overall `investigate_ip_full` and ASN lookup wait (s) |
| `INTEL_CACHE_TTL_SECONDS` | `900` | Per-IP response cache (avoids duplicate lookups in one session) |
| `INTEL_BLOCKLIST_REFRESH_HOURS` | `6` | Blocklist refresh interval |
| `INTEL_USER_AGENT` | `ip-intel-mcp/0.1` | HTTP User-Agent |
| `SHODAN_API_KEY` | unset | Enables `find_ips_by_hostname` |
| `ABUSEIPDB_API_KEY` | unset | Presence is reported by `config`; provider is not yet integrated |
| `VT_API_KEY` | unset | Presence is reported by `config`; provider is not yet integrated |

## Design notes

- **Two data layers.** Stateless protocol queries (DNS/HTTP) run per call;
  multi-megabyte blocklists are downloaded in the background and held in a
  pure-stdlib CIDR interval set (sorted, disjoint segments + `bisect`,
  O(log n) lookup) — no pytricia, no compiled deps.
- **Keys are optional and environment-driven.** The `config` tool reports
  only whether a key is set; it never returns secret values. Restart the
  server after changing environment variables.
- **Graceful degradation.** Each source reports status and error details so a
  dead endpoint does not erase successful results from other sources.
- **Non-blocking blocklist warm-up.** A first reputation call returns promptly
  without waiting for the initial download and reports blocklist status
  `stale` until the lists finish loading; subsequent calls use the loaded lists.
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

`docker-compose.yml` serves Streamable HTTP on **http://127.0.0.1:8000/mcp** — the port
is published bound to `127.0.0.1`, so it is reachable from your machine only.
Point an MCP client at that URL, or set `INTEL_TRANSPORT=stdio` in your
`.env` and launch the container with `docker compose run --rm ip-intel-mcp`
instead. Every other `INTEL_*` variable passes through from your shell or a
`.env` file — set `INTEL_DNS_SERVERS` there for the Spamhaus caveat above.

## Development

```bash
pip install -e ".[test]"
pytest
```

Layout: `config.py` (env), `net.py` (shared HTTP/DNS), `cache.py` (TTL +
single-flight), `sources/` (one module per provider), `blocklists.py`
(download/parse/interval set), `intel.py` (composition), `server.py`
(MCP tools).
