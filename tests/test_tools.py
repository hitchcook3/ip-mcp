import asyncio

import pytest

from ip_intel_mcp import config, intel
from ip_intel_mcp.blocklists import BlocklistStore
from ip_intel_mcp.sources import ripe_asn
from ip_intel_mcp.server import (
    _validate_asn,
    _validate_hostname,
    mcp,
)


def test_native_tool_catalog_has_structured_outputs():
    tools = mcp._tool_manager.list_tools()
    names = {tool.name for tool in tools}
    assert names == {
        "enrich_ip_network",
        "check_ip_reputation",
        "get_ip_exposure",
        "investigate_ip_full",
        "refresh_blocklists",
        "list_asn_resources",
        "investigate_domain",
        "find_ips_by_hostname",
        "discover_domain_hosts",
        "trace_ip_paths",
        "triage_ips",
        "config",
    }
    assert all(tool.output_schema for tool in tools)
    assert [resource.name for resource in mcp._resource_manager.list_resources()] == [
        "blocklists_status"
    ]
    assert [prompt.name for prompt in mcp._prompt_manager.list_prompts()] == [
        "investigate-indicator"
    ]


def test_config_tool_returns_structured_object():
    text_content, structured = asyncio.run(mcp.call_tool("config", {}))
    assert text_content
    assert structured["providers"]["shodan"]["configured"] is False


@pytest.mark.asyncio
async def test_blocklist_warmup_does_not_block_reputation(monkeypatch):
    store = BlocklistStore()
    started = asyncio.Event()

    async def delayed_refresh():
        started.set()
        await asyncio.sleep(0.01)
        store.refresh_after = float("inf")
        return {}

    monkeypatch.setattr(store, "refresh", delayed_refresh)
    await store.ensure_loaded()
    await started.wait()
    assert store.status()["status"] == "stale"
    await store._refresh_task


def test_asn_and_hostname_validation():
    assert _validate_asn(" as00127 ") == "AS127"
    assert _validate_hostname("BÜCHER.example.") == "xn--bcher-kva.example"
    with pytest.raises(ValueError):
        _validate_asn("AS0")
    with pytest.raises(ValueError):
        _validate_hostname("https://example.com")


@pytest.mark.asyncio
async def test_full_investigation_returns_completed_sections_when_partial(monkeypatch):
    async def completed(ip):
        return {"ip": ip}

    async def slow(ip):
        await asyncio.sleep(0.1)
        return {"ip": ip}

    monkeypatch.setattr(config, "LOOKUP_TIMEOUT", 0.01)
    monkeypatch.setattr(intel, "enrich_ip_network", completed)
    monkeypatch.setattr(intel, "check_ip_reputation", slow)
    monkeypatch.setattr(intel, "get_ip_exposure", completed)

    result = await intel.investigate_ip_full("8.8.8.8")
    assert result["partial"] is True
    assert result["network"] == {"ip": "8.8.8.8"}
    assert result["exposure"] == {"ip": "8.8.8.8"}
    assert result["reputation"]["status"] == "stale"
    with pytest.raises(TimeoutError):
        await intel.investigate_ip_full("8.8.8.8", partial=False)


@pytest.mark.asyncio
async def test_domain_investigation_resolves_records_and_enriches_apex(monkeypatch):
    queries = []

    async def resolve(name, record):
        queries.append((name, record))
        if name == "_dmarc.example.com":
            return ["v=DMARC1; p=reject"]
        if record == "A":
            return ["192.0.2.10"]
        if record == "TXT":
            return ["v=spf1 -all"]
        return []

    async def investigate(ip, partial=True):
        return {"ip": ip, "partial": False}

    monkeypatch.setattr(intel.net, "resolve", resolve)
    monkeypatch.setattr(intel, "investigate_ip_full", investigate)
    result = await intel.investigate_domain("example.com")

    assert result["apex_ips"] == ["192.0.2.10"]
    assert result["spf"] == ["v=spf1 -all"]
    assert result["dmarc"] == ["v=DMARC1; p=reject"]
    assert result["ip_investigations"]["192.0.2.10"]["ip"] == "192.0.2.10"
    assert ("_dmarc.example.com", "TXT") in queries


@pytest.mark.asyncio
async def test_asn_lookup_combines_registration_prefixes_and_neighbors(monkeypatch):
    async def service_for_asn(asn):
        return {"status": "ok", "service": "https://rdap.example/autnum/"}

    async def get_json(url, params=None):
        if "/autnum/" in url:
            return {
                "handle": "AS127",
                "name": "Example network",
                "entities": [
                    {
                        "handle": "ORG-EXAMPLE",
                        "roles": ["registrant"],
                        "vcardArray": [
                            "vcard",
                            [["fn", {}, "text", "Example Org"]],
                        ],
                    }
                ],
                "sponsoringOrganization": {"name": "Sponsor"},
            }
        if "announced-prefixes" in url:
            return {
                "data": {
                    "prefixes": [
                        {"prefix": "192.0.2.0/24", "timelines": []},
                    ]
                }
            }
        if "asn-neighbours" in url:
            return {
                "data": {
                    "neighbours": [
                        {"asn": 1, "type": "left"},
                        {"asn": 2, "type": "right"},
                        {"asn": 3, "type": "undefined"},
                    ]
                }
            }
        return {
            "objects": {
                "object": [
                    {
                        "attributes": {
                            "attribute": [
                                {"name": "route", "value": "192.0.2.0/24"},
                                {"name": "netname", "value": "EXAMPLE-NET"},
                                {"name": "descr", "value": "Example route"},
                                {"name": "org", "value": "ORG-EXAMPLE"},
                            ]
                        }
                    }
                ]
            }
        }

    monkeypatch.setattr(ripe_asn.rdap_bootstrap, "service_for_asn", service_for_asn)
    monkeypatch.setattr(ripe_asn.net, "get_json", get_json)
    result = await ripe_asn.lookup("AS127")

    assert result["registration"]["sponsoring_organization"] == "Sponsor"
    assert result["registration"]["entities"][0]["name"] == "Example Org"
    assert result["prefixes"]["items"][0]["family"] == "ipv4"
    assert [item["asn"] for item in result["neighbors"]["upstream"]] == [1]
    assert [item["asn"] for item in result["neighbors"]["downstream"]] == [2]
    assert [item["asn"] for item in result["neighbors"]["peers"]] == [3]
    assert result["route_objects"]["items"][0]["netname"] == "EXAMPLE-NET"
