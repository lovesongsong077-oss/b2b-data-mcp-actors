"""Live end-to-end tests across all 5 MCP tools over real stdio and Streamable HTTP transports."""

from __future__ import annotations

import asyncio
import json
import subprocess
import sys

import httpx
import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


def _server_params() -> StdioServerParameters:
    return StdioServerParameters(
        command=sys.executable,
        args=["-m", "b2b_data_mcp", "--transport", "stdio"],
        env=None,
    )


@pytest.mark.asyncio
async def test_live_all_five_tools_normal_and_negative_paths() -> None:
    async with stdio_client(_server_params()) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()

            # 1. audit_b2b_domain — live normal path + NXDOMAIN negative path
            dom_ok = await session.call_tool("audit_b2b_domain", {"target": "stripe.com", "max_contact_pages": 1})
            assert dom_ok.is_error is False
            dom_data = dom_ok.structured_content
            assert dom_data["status"] == "ok"
            assert dom_data["domain"] == "stripe.com"
            assert dom_data["hasMx"] is True
            assert dom_data["deliverabilityScore"] >= 70
            assert len(dom_data["techStack"]) >= 1

            dom_nx = await session.call_tool("audit_b2b_domain", {"target": "nonexistent-b2b-mcp-xyz-99999.invalid"})
            assert dom_nx.is_error is False
            assert dom_nx.structured_content["status"] == "error"
            assert dom_nx.structured_content["errorCode"] == "NXDOMAIN"

            # 2. audit_geo_ai_readiness — live Fix Pack generation + WAF 403 negative path
            geo_ok = await session.call_tool(
                "audit_geo_ai_readiness",
                {"url": "https://python.org", "generate_fix_pack": True, "max_discovery_pages": 4},
            )
            assert geo_ok.is_error is False
            geo_data = geo_ok.structured_content
            assert geo_data["status"] == "ok"
            assert geo_data["geoScore"] >= 40
            assert geo_data["generatedLlmsTxt"] and "# " in geo_data["generatedLlmsTxt"]
            assert geo_data["generatedRobotsTxtPatch"] and "GPTBot" in geo_data["generatedRobotsTxtPatch"]
            assert geo_data["generatedJsonLd"] and "@graph" in geo_data["generatedJsonLd"]
            assert geo_data["discoveredSubpagesCount"] >= 2
            assert geo_data["liveAiBotSummary"]["botsTested"] == 6
            assert geo_data["liveAiBotSummary"]["verifiedAccessibleCount"] == 6
            assert geo_data["siteAvgAeoCitability"] > 0
            assert "lafa800/geo-ai-search-readiness-auditor" in geo_data["cloudScaleNote"]

            geo_waf = await session.call_tool(
                "audit_geo_ai_readiness",
                {"url": "https://httpbin.org/status/403", "generate_fix_pack": False},
            )
            assert geo_waf.is_error is False
            assert geo_waf.structured_content["status"] == "error"
            assert geo_waf.structured_content["errorCode"] == "WAF_BLOCKED_HTTP_403"

            # 3. fetch_ats_buying_intent_jobs — live Greenhouse board + 404 negative path
            ats_ok = await session.call_tool(
                "fetch_ats_buying_intent_jobs",
                {"board": "greenhouse:anthropic", "max_jobs": 5},
            )
            assert ats_ok.is_error is False
            ats_data = ats_ok.structured_content
            assert ats_data["status"] == "ok"
            assert ats_data["atsProvider"] == "greenhouse"
            assert ats_data["matchedJobCount"] >= 1
            assert ats_data["jobs"][0]["title"]

            ats_404 = await session.call_tool(
                "fetch_ats_buying_intent_jobs",
                {"board": "nonexistent-ats-board-xyz-99999", "max_jobs": 3},
            )
            assert ats_404.is_error is False
            assert ats_404.structured_content["status"] == "board_not_found"
            assert ats_404.structured_content["matchedJobCount"] == 0

            # 4. inspect_shopify_catalog_diff — live store + synthetic price_drop diff + non-Shopify error
            shop_ok = await session.call_tool(
                "inspect_shopify_catalog_diff",
                {"store_url": "allbirds.com", "max_products": 5},
            )
            assert shop_ok.is_error is False
            shop_data = shop_ok.structured_content
            assert shop_data["status"] == "ok"
            assert shop_data["returnedCount"] >= 1
            assert len(shop_data["nextSnapshot"]) >= 1

            # Feed back snapshot with an artificially higher previous price on SKU #0 to prove price_drop diff
            modified_snapshot = [dict(item) for item in shop_data["nextSnapshot"]]
            modified_snapshot[0]["minPrice"] = float(modified_snapshot[0]["minPrice"]) + 25.0
            shop_diff = await session.call_tool(
                "inspect_shopify_catalog_diff",
                {
                    "store_url": "allbirds.com",
                    "max_products": 5,
                    "previous_snapshot": modified_snapshot,
                    "only_changes": True,
                },
            )
            assert shop_diff.is_error is False
            diff_data = shop_diff.structured_content
            assert diff_data["status"] == "ok"
            assert diff_data["diffSummary"].get("price_drop", 0) >= 1

            shop_bad = await session.call_tool(
                "inspect_shopify_catalog_diff",
                {"store_url": "example.com", "max_products": 3},
            )
            assert shop_bad.is_error is False
            assert shop_bad.structured_content["status"] == "error"

            # 5. search_sec_form_d_filings — live SEC EDGAR Form D with pooled-fund exclusion
            sec_ok = await session.call_tool(
                "search_sec_form_d_filings",
                {"days_back": 14, "max_results": 3, "exclude_pooled_funds": True},
            )
            assert sec_ok.is_error is False
            sec_data = sec_ok.structured_content
            assert sec_data["status"] == "ok"
            assert sec_data["totalEftsHits"] > 0
            assert sec_data["returnedCount"] >= 1
            for filing in sec_data["filings"]:
                assert filing["isPooledInvestmentFund"] is False
                assert filing["accessionNumber"]
                assert filing["companyName"]


@pytest.mark.asyncio
async def test_streamable_http_transport_handshake_and_tools_list() -> None:
    port = 18765
    proc = subprocess.Popen(
        [sys.executable, "-m", "b2b_data_mcp", "--transport", "streamable-http", "--host", "127.0.0.1", "--port", str(port)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        endpoint = f"http://127.0.0.1:{port}/mcp"
        headers = {
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json",
        }
        init_payload = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "http-smoke", "version": "1.0.0"},
            },
        }
        tools_payload = {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list",
            "params": {},
        }

        async with httpx.AsyncClient(timeout=10.0) as client:
            resp_init = None
            for _ in range(25):
                try:
                    resp_init = await client.post(endpoint, headers=headers, json=init_payload)
                    if resp_init.status_code == 200:
                        break
                except httpx.ConnectError:
                    await asyncio.sleep(0.2)
            assert resp_init is not None and resp_init.status_code == 200, f"HTTP init failed: {resp_init}"

            resp_tools = await client.post(endpoint, headers=headers, json=tools_payload)
            assert resp_tools.status_code == 200
            body_text = resp_tools.text
            # Handle either direct JSON or SSE `data: {...}` framing
            parsed = None
            if body_text.strip().startswith("{"):
                parsed = json.loads(body_text)
            else:
                for line in body_text.splitlines():
                    if line.startswith("data:"):
                        parsed = json.loads(line[5:].strip())
                        break
            assert parsed is not None
            names = [t["name"] for t in parsed["result"]["tools"]]
            assert len(names) == 5
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
