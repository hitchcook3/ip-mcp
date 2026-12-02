import asyncio

import pytest

from ip_intel_mcp import config, intel
from ip_intel_mcp.blocklists import BlocklistStore, CIDRSet, parse_cidrs
from ip_intel_mcp.server import blocklists_status, investigate_indicator
from ip_intel_mcp.server import mcp
from ip_intel_mcp.sources import (
    crtsh,
    peeringdb,
    rdap,
    rdap_bootstrap,
    ripe_routing,
    spamhaus_dnsbl,
)


@pytest.mark.asyncio
async def test_non_global_ip_skips_live_sources(monkeypatch):
    async def unexpected(*args, **kwargs):
        raise AssertionError("live source should not be called")

    monkeypatch.setattr(intel.sources.cymru, "lookup", unexpected)
    monkeypatch.setattr(intel.sources.rdap, "lookup", unexpected)
    monkeypatch.setattr(intel.sources.ripestat, "lookup", unexpected)
    result = await intel.enrich_ip_network("10.2.3.4")
    assert result["classification"] == {"type": "non_routable", "is_global": False}
    assert {result[key]["status"] for key in ("cymru", "rdap", "ripestat")} == {"skipped"}


@pytest.mark.asyncio
async def test_rdap_bootstrap_selects_and_caches_authoritative_services(monkeypatch, tmp_path):
    bootstrap_docs = {
        "ipv4": {"services": [[["8.8.8.0/24"], ["https://rdap.example/ip/"]]]},
        "ipv6": {"services": [[["2001:4860::/32"], ["https://rdap6.example/ip/"]]]},
        "autnum": {"services": [[["1-4294967295"], ["https://rdap-as.example/autnum/"]]]},
    }
    calls = []

    async def get_json(url, params=None):
        calls.append(url)
        name = url.rsplit("/", 1)[-1].removesuffix(".json")
        name = "autnum" if name == "asn" else name
        return bootstrap_docs[name]

    monkeypatch.setattr(rdap_bootstrap, "_memory", {})
    monkeypatch.setattr(rdap_bootstrap.config, "cache_dir", lambda: tmp_path)
    monkeypatch.setattr(rdap_bootstrap.net, "get_json", get_json)

    v4 = await rdap_bootstrap.service_for_ip("8.8.8.8")
    v6 = await rdap_bootstrap.service_for_ip("2001:4860::1")
    asn = await rdap_bootstrap.service_for_asn("AS3333")
    assert v4["service"] == "https://rdap.example/ip/"
    assert v6["service"] == "https://rdap6.example/ip/"
    assert asn["service"] == "https://rdap-as.example/autnum/"
    assert len(calls) == 3

    async def should_use_disk_cache(url, params=None):
        raise AssertionError("fresh bootstrap should be cached")

    monkeypatch.setattr(rdap_bootstrap.net, "get_json", should_use_disk_cache)
    assert (await rdap_bootstrap.service_for_ip("8.8.8.9"))["status"] == "ok"


@pytest.mark.asyncio
async def test_rdap_bootstrap_uses_fresh_data_when_cache_is_unwritable(monkeypatch, tmp_path):
    cache_path = tmp_path / "not-a-directory"
    cache_path.write_text("block cache directory creation", encoding="utf-8")
    monkeypatch.setattr(rdap_bootstrap, "_memory", {})
    monkeypatch.setattr(rdap_bootstrap.config, "cache_dir", lambda: cache_path)

    async def get_json(url, params=None):
        return {"services": [[["8.8.8.0/24"], ["https://rdap.example/"]]]}

    monkeypatch.setattr(rdap_bootstrap.net, "get_json", get_json)
    result = await rdap_bootstrap.service_for_ip("8.8.8.8")
    assert result["service"] == "https://rdap.example/"
    assert result["status"] == "ok"
    assert "could not persist" in result["cache_error"]


@pytest.mark.asyncio
async def test_rdap_uses_direct_service_selected_from_bootstrap(monkeypatch):
    requested = []

    async def service_for_ip(ip):
        return {"status": "ok", "service": "https://rdap.example/registry/"}

    async def get_json(url, params=None):
        requested.append(url)
        return {"name": "Example", "entities": [], "events": [], "remarks": []}

    monkeypatch.setattr(rdap.rdap_bootstrap, "service_for_ip", service_for_ip)
    monkeypatch.setattr(rdap.net, "get_json", get_json)
    result = await rdap.lookup("8.8.8.8")

    assert requested == ["https://rdap.example/registry/ip/8.8.8.8"]
    assert result["status"] == "ok"
    assert result["bootstrap_status"] == "ok"


@pytest.mark.asyncio
async def test_rdap_exposes_bootstrap_cache_error(monkeypatch):
    async def service_for_ip(ip):
        return {
            "status": "ok",
            "service": "https://rdap.example/registry/",
            "cache_error": "cache directory is read-only",
        }

    async def get_json(url, params=None):
        return {"name": "Example", "entities": [], "events": [], "remarks": []}

    monkeypatch.setattr(rdap.rdap_bootstrap, "service_for_ip", service_for_ip)
    monkeypatch.setattr(rdap.net, "get_json", get_json)
    result = await rdap.lookup("8.8.8.8")
    assert result["bootstrap_cache_error"] == "cache directory is read-only"


@pytest.mark.asyncio
async def test_crtsh_normalizes_names_and_rejects_out_of_domain_entries(monkeypatch):
    class Response:
        status_code = 200

        def json(self):
            return [
                {
                    "id": 1,
                    "name_value": "*.www.example.com\napi.example.com\nexample.org",
                    "issuer_name": "Test CA",
                    "not_before": "2026-01-01",
                }
            ]

    class Client:
        async def get(self, url, params=None):
            assert params == {"q": "%.example.com", "output": "json"}
            return Response()

    async def postgres_unavailable(domain):
        raise RuntimeError("connection pool full")

    monkeypatch.setattr(crtsh, "_lookup_postgres", postgres_unavailable)
    monkeypatch.setattr(crtsh, "_postgres_cooldown_until", 0.0)
    monkeypatch.setattr(crtsh.net, "http", lambda: Client())
    result = await crtsh.lookup("example.com")
    assert result["source"] == "http_fallback"
    assert "connection pool full" in result["postgres_error"]
    assert [row["hostname"] for row in result["subdomains"]] == [
        "api.example.com",
        "www.example.com",
    ]
    assert result["subdomains"][0]["certificates"][0]["issuer"] == "Test CA"


@pytest.mark.asyncio
async def test_crtsh_postgres_uses_single_autocommit_web_api_query(monkeypatch):
    executed = []
    response = (
        '[BEGIN_HEADERS]\nContent-Type: application/json\n'
        '[END_HEADERS]\n'
        '[{"id": 1, "name_value": "api.example.com"}]'
    )

    class Cursor:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return None

        async def execute(self, query, params=None):
            executed.append((query, params))

        async def fetchone(self):
            return (response,)

    class Connection:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return None

        def cursor(self):
            return Cursor()

    async def connect(conninfo, connect_timeout, autocommit):
        assert "host=crt.sh" in conninfo
        assert connect_timeout == 2
        assert autocommit is True
        return Connection()

    monkeypatch.setattr(crtsh.psycopg.AsyncConnection, "connect", connect)
    records = await crtsh._lookup_postgres("example.com")

    assert records == [{"id": 1, "name_value": "api.example.com"}]
    assert len(executed) == 1
    assert "public.web_apis" in executed[0][0]
    assert executed[0][1] == (
        "",
        ["q", "output"],
        ["%.example.com", "json"],
    )


@pytest.mark.asyncio
async def test_crtsh_prefers_postgres_when_available(monkeypatch):
    async def postgres(domain):
        return [{"id": 2, "name_value": "api.example.com"}]

    async def unexpected_http(domain):
        raise AssertionError("HTTP should not be used when PostgreSQL succeeds")

    monkeypatch.setattr(crtsh, "_lookup_postgres", postgres)
    monkeypatch.setattr(crtsh, "_lookup_http", unexpected_http)
    monkeypatch.setattr(crtsh, "_postgres_cooldown_until", 0.0)
    result = await crtsh.lookup("example.com")

    assert result["source"] == "postgres"
    assert result["subdomains"][0]["hostname"] == "api.example.com"


@pytest.mark.asyncio
async def test_crtsh_postgres_timeout_keeps_http_fallback_budget(monkeypatch):
    async def slow_postgres(domain):
        await asyncio.sleep(1)

    async def http_fallback(domain):
        return [{"id": 3, "name_value": "api.example.com"}]

    monkeypatch.setattr(crtsh, "_POSTGRES_TIMEOUT", 0.1)
    monkeypatch.setattr(crtsh.config, "HTTP_TIMEOUT", 0.05)
    monkeypatch.setattr(crtsh, "_lookup_postgres", slow_postgres)
    monkeypatch.setattr(crtsh, "_lookup_http", http_fallback)
    monkeypatch.setattr(crtsh, "_postgres_cooldown_until", 0.0)

    result = await crtsh.lookup("example.com")

    assert result["source"] == "http_fallback"
    assert result["subdomains"][0]["hostname"] == "api.example.com"
    assert "TimeoutError" in result["postgres_error"]


@pytest.mark.asyncio
async def test_domain_discovery_resolves_ct_names_without_connecting_to_hosts(monkeypatch):
    async def lookup(domain, limit):
        return {
            "status": "ok",
            "subdomains": [
                {"hostname": "api.example.com"},
                {"hostname": "private.example.com"},
            ],
        }

    async def resolve(name, record):
        if name == "api.example.com" and record == "A":
            return ["8.8.8.8"]
        if name == "private.example.com" and record == "A":
            return ["10.0.0.2"]
        return []

    monkeypatch.setattr(intel.sources.crtsh, "lookup", lookup)
    monkeypatch.setattr(intel.net, "resolve", resolve)
    result = await intel.discover_domain_hosts("example.com")

    assert result["hosts"][0]["ips"] == ["8.8.8.8"]
    assert result["hosts"][0]["classification"]["8.8.8.8"] == "global"
    assert result["hosts"][1]["classification"]["10.0.0.2"] == "non_routable"


@pytest.mark.asyncio
async def test_domain_discovery_marks_failed_empty_ct_results_partial(monkeypatch):
    async def lookup(domain, limit):
        return {"status": "stale", "error": "crt.sh unavailable", "subdomains": []}

    monkeypatch.setattr(intel.sources.crtsh, "lookup", lookup)
    result = await intel.discover_domain_hosts("failed-empty-ct.example")
    assert result["hosts"] == []
    assert result["partial"] is True
    assert result["certificate_transparency"]["status"] == "stale"


@pytest.mark.asyncio
async def test_peeringdb_network_exchange_and_facility_mapping(monkeypatch):
    async def get(resource, params):
        if resource == "net":
            return {"status": "ok", "data": [{"id": 10, "name": "Example", "asn": 64500, "info_type": "NSP"}]}
        if resource == "netixlan":
            return {"status": "ok", "data": [{"ix_id": 20, "speed": 10000, "operational": True}]}
        if resource == "netfac":
            return {"status": "ok", "data": [{"fac_id": 30}]}
        if resource == "ix":
            return {"status": "ok", "data": [{"id": 20, "name": "IX One", "city": "Example City"}]}
        if resource == "fac":
            return {"status": "ok", "data": [{"id": 30, "name": "DC One", "country": "US"}]}
        raise AssertionError(resource)

    monkeypatch.setattr(peeringdb, "_get", get)
    result = await peeringdb.lookup("AS64500")
    assert result["network"]["network_type"] == "NSP"
    assert result["exchanges"]["items"][0]["name"] == "IX One"
    assert result["facilities"]["items"][0]["name"] == "DC One"


@pytest.mark.asyncio
async def test_ripe_routing_parses_paths_and_rpki_validity(monkeypatch):
    async def get_json(url, params=None):
        if "looking-glass" in url:
            return {
                "status_code": 200,
                "data": {
                    "rrcs": [
                        {
                            "rrc": "RRC01",
                            "location": "London, GB",
                            "peers": [
                                {
                                    "as_path": "64501 64500",
                                    "asn_origin": "64500",
                                    "peer": "192.0.2.2",
                                }
                            ],
                        }
                    ]
                },
            }
        return {
            "status_code": 200,
            "data": {
                "prefix": "203.0.113.0/24",
                "status": "valid",
                "validating_roas": [{"origin": "64500"}],
            },
        }

    monkeypatch.setattr(ripe_routing.net, "get_json", get_json)
    paths = await ripe_routing.looking_glass("203.0.113.0/24")
    rpki = await ripe_routing.rpki_validation("203.0.113.0/24", "64500")
    assert paths["observations"][0]["as_path"] == "64501 64500"
    assert rpki["validity"] == "valid"
    assert rpki["validating_roas"][0]["origin"] == "64500"


@pytest.mark.asyncio
async def test_triage_bounds_inputs_and_reports_invalid_and_non_global(monkeypatch):
    store = BlocklistStore()
    matcher = CIDRSet()
    matcher.add(parse_cidrs("10.0.0.0/8")[0], "test-list")
    matcher.build()
    store.matchers = {"test-list": matcher}
    store.counts = {"test-list": 1}

    async def no_refresh():
        return None

    async def lookup(ip):
        return {"asn": "15169", "prefix": "8.8.8.0/24"}

    monkeypatch.setattr(intel.blocklists, "store", store)
    monkeypatch.setattr(store, "ensure_loaded", no_refresh)
    monkeypatch.setattr(intel.sources.cymru, "lookup", lookup)
    result = await intel.triage_ips(["8.8.8.8", "10.1.2.3", "bad-ip"])

    assert result["results"][0]["cymru"]["status"] == "ok"
    assert result["results"][1]["cymru"]["status"] == "skipped"
    assert result["results"][1]["blocklists"]["matched"] == {"test-list": ["test-list"]}
    assert result["results"][2]["status"] == "invalid"
    with pytest.raises(ValueError):
        await intel.triage_ips(["8.8.8.8"] * 51)


@pytest.mark.asyncio
async def test_triage_of_only_non_global_ips_never_starts_blocklist_download(monkeypatch):
    async def unexpected_refresh():
        raise AssertionError("non-global triage must not refresh remote lists")

    monkeypatch.setattr(intel.blocklists.store, "ensure_loaded", unexpected_refresh)
    result = await intel.triage_ips(["10.0.0.1"])
    assert result["results"][0]["classification"]["type"] == "non_routable"
    assert result["results"][0]["cymru"]["status"] == "skipped"


@pytest.mark.asyncio
async def test_trace_ip_paths_combines_route_observations_and_rpki(monkeypatch):
    async def cymru(ip):
        return {
            "prefix": "1.1.1.0/24",
            "asn": "13335",
            "all_origin_asns": ["13335"],
        }

    async def looking_glass(prefix):
        return {"status": "ok", "observations": [{"as_path": "64500 13335"}]}

    async def rpki(prefix, origin):
        return {"status": "ok", "origin": origin, "validity": "valid"}

    monkeypatch.setattr(intel.sources.cymru, "lookup", cymru)
    monkeypatch.setattr(intel.sources.ripe_routing, "looking_glass", looking_glass)
    monkeypatch.setattr(intel.sources.ripe_routing, "rpki_validation", rpki)
    result = await intel.trace_ip_paths("1.1.1.1")

    assert result["prefix"] == "1.1.1.0/24"
    assert result["looking_glass"]["observations"][0]["as_path"] == "64500 13335"
    assert result["rpki"]["items"][0]["validity"] == "valid"


def test_spamhaus_config_warning_and_mcp_resource_prompt(monkeypatch):
    monkeypatch.setattr(config, "DNS_SERVERS", ["8.8.8.8"])
    status = blocklists_status()
    prompt = investigate_indicator("example.com")
    assert "last_refreshed_at" in status
    assert "trace_ip_paths" in prompt
    assert "unknown rather than clean" in prompt
    assert intel.get_config()["spamhaus_zen"]["public_resolver_warning"] is True


@pytest.mark.asyncio
async def test_ripe_routing_preserves_retry_after(monkeypatch):
    async def lookup(endpoint, params):
        return {
            "source_status": "stale",
            "error": "rate limited",
            "retry_after": 30,
        }

    monkeypatch.setattr(ripe_routing, "_lookup", lookup)
    assert (await ripe_routing.looking_glass("1.1.1.0/24"))["retry_after"] == 30
    assert (await ripe_routing.rpki_validation("1.1.1.0/24", "13335"))["retry_after"] == 30


@pytest.mark.asyncio
async def test_resource_and_prompt_are_callable_over_mcp_api():
    resource = await mcp.read_resource("resource://blocklists/status")
    prompt = await mcp.get_prompt(
        "investigate-indicator",
        {"indicator": "example.com"},
    )
    assert resource
    assert "example.com" in prompt.messages[0].content.text


@pytest.mark.asyncio
async def test_spamhaus_resolver_error_is_never_a_positive_listing(monkeypatch):
    async def resolve(name, record):
        return ["127.255.255.253"]

    monkeypatch.setattr(spamhaus_dnsbl.net, "resolve", resolve)
    result = await spamhaus_dnsbl.lookup("8.8.8.8")
    assert result["listed"] is None
    assert "unknown resolver error code" in result["error"]
    assert intel._source_result(result)["status"] == "stale"


@pytest.mark.asyncio
async def test_spamhaus_unknown_code_in_listing_range_is_not_silently_clean(monkeypatch):
    async def resolve(name, record):
        return ["127.0.0.5"]

    monkeypatch.setattr(spamhaus_dnsbl.net, "resolve", resolve)
    result = await spamhaus_dnsbl.lookup("8.8.8.8")
    assert result["listed"] == ["Spamhaus ZEN listing (127.0.0.5)"]
    assert intel._source_result(result)["status"] == "ok"
