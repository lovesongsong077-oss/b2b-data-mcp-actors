"""Offline-safe MCP protocol, TDQS 1.2 schema quality, SSRF, and packaging tests."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from b2b_data_mcp.security import extract_public_hostname
from b2b_data_mcp.server import _build_dns_fix_recommendations

REPO_ROOT = Path(__file__).resolve().parents[1]
EXPECTED_TOOLS = {
    "audit_b2b_domain",
    "audit_geo_ai_readiness",
    "fetch_ats_buying_intent_jobs",
    "inspect_shopify_catalog_diff",
    "search_sec_form_d_filings",
}


def _tdqs_compute_signals(tool_dict: dict[str, Any]) -> dict[str, Any]:
    """Deterministic TDQS 1.2 Stage-1 context signal calculator (https://tdqs.dev/spec)."""
    schema = tool_dict.get("inputSchema") or {}
    props = schema.get("properties") or {}
    req = schema.get("required") or []

    param_count = len(props)
    params_with_desc = sum(1 for p in props.values() if isinstance(p, dict) and bool((p.get("description") or "").strip()))
    coverage = round((params_with_desc / param_count) * 100) if param_count > 0 else 100

    # Required subtree cost (flat scalars => depth=1, unionChoiceCount=0)
    req_field_count = len(req)
    schema_depth = 1 if param_count > 0 else 0
    union_choices = 0
    for key in req:
        sub = props.get(key) or {}
        if sub.get("type") == "object":
            schema_depth = max(schema_depth, 2)
        if "anyOf" in sub or "oneOf" in sub:
            branches = [b for b in (sub.get("anyOf") or sub.get("oneOf") or []) if b != {"type": "null"}]
            if len(branches) > 1:
                union_choices += len(branches) - 1

    invocation_cost = req_field_count + 2 * max(0, schema_depth - 1) + 2 * union_choices
    title = tool_dict.get("title") or ""
    name = tool_dict.get("name") or ""
    annotations = tool_dict.get("annotations") or {}

    return {
        "name": name,
        "paramCount": param_count,
        "requiredParamCount": len(req),
        "schemaDescriptionCoverage": coverage,
        "invocationCost": invocation_cost,
        "hasOutputSchema": bool(tool_dict.get("outputSchema")),
        "hasAnnotations": bool(annotations),
        "annotations": annotations,
        "titleIsMeaningful": bool(title and title != name and len(title) > len(name)),
    }


def _server_params() -> StdioServerParameters:
    return StdioServerParameters(
        command=sys.executable,
        args=["-m", "b2b_data_mcp", "--transport", "stdio"],
        env=None,
    )


def test_packaging_glama_json_and_dockerfile_hygiene() -> None:
    glama = json.loads((REPO_ROOT / "glama.json").read_text(encoding="utf-8"))
    assert glama["$schema"] == "https://glama.ai/mcp/schemas/server.json"
    assert glama["maintainers"] == ["lovesongsong077-oss"]

    pyproject = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert 'license = "MIT"' in pyproject
    assert 'b2b-data-mcp = "b2b_data_mcp.server:main"' in pyproject

    dockerfile = (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert "USER mcpuser" in dockerfile
    assert 'ENTRYPOINT ["b2b-data-mcp"]' in dockerfile
    assert "PYTHONUNBUFFERED=1" in dockerfile

    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    assert "docker build -t b2b-data-mcp ." in readme
    assert "b2b-data-mcp" in readme


def test_dns_fix_recommendations_synthesis() -> None:
    fixes = _build_dns_fix_recommendations(
        "acme-example.com",
        has_mx=True,
        has_spf=False,
        spf_strictness="missing",
        has_dmarc=False,
        dmarc_policy="missing",
        email_provider="Google Workspace",
    )
    assert len(fixes) == 2
    assert any("include:_spf.google.com" in f.recommendedValue for f in fixes)
    assert any(f.host == "_dmarc" and "v=DMARC1" in f.recommendedValue for f in fixes)


@pytest.mark.parametrize(
    "bad_target",
    [
        "",
        "   ",
        "localhost",
        "http://localhost:8000",
        "http://127.0.0.1/admin",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.1",
        "http://192.168.1.1",
        "http://[::1]:8080",
        "http://metadata.google.internal/computeMetadata/v1/",
        "file:///etc/passwd",
        "ftp://example.com/resource",
        "https://user:secret@example.com",
        "not-a-domain",
    ],
)
def test_ssrf_and_invalid_target_validator(bad_target: str) -> None:
    with pytest.raises(ValueError):
        extract_public_hostname(bad_target)


@pytest.mark.asyncio
async def test_mcp_stdio_handshake_introspection_and_tdqs_gates() -> None:
    async with stdio_client(_server_params()) as (read, write):
        async with ClientSession(read, write) as session:
            init = await session.initialize()
            assert init.server_info.name == "b2b-data-mcp"
            assert init.server_info.version == "2.0.0"

            tools_resp = await session.list_tools()
            tools = tools_resp.tools
            names = {t.name for t in tools}
            assert names == EXPECTED_TOOLS

            costs: dict[str, int] = {}
            for tool in tools:
                dump = tool.model_dump(by_alias=True, exclude_none=True)
                sig = _tdqs_compute_signals(dump)

                # Hard TDQS 1.2 gates
                desc = (dump.get("description") or "").strip()
                assert len(desc) >= 220, f"{tool.name} description too thin"
                assert desc.lower() != tool.name.lower(), f"{tool.name} tautological description"
                assert "do NOT use" in desc, f"{tool.name} missing explicit negative usage boundary"
                assert "No API key required" in desc, f"{tool.name} missing zero-auth behavioral disclosure"

                assert sig["titleIsMeaningful"] is True, f"{tool.name} title not meaningful"
                assert sig["schemaDescriptionCoverage"] == 100, f"{tool.name} missing param descriptions"
                assert sig["hasOutputSchema"] is True, f"{tool.name} missing outputSchema"
                assert sig["hasAnnotations"] is True, f"{tool.name} missing annotations"

                ann = sig["annotations"]
                assert ann.get("readOnlyHint") is True
                assert ann.get("destructiveHint") is False
                assert ann.get("idempotentHint") is True
                assert ann.get("openWorldHint") is True

                assert sig["invocationCost"] <= 1, f"{tool.name} invocationCost too high: {sig['invocationCost']}"
                costs[tool.name] = sig["invocationCost"]

            # Verify zero TDQS 1.2 shadow candidates across all pairs
            for t1, c1 in costs.items():
                for t2, c2 in costs.items():
                    if t1 == t2:
                        continue
                    assert not (c2 >= 2 * c1 and (c2 - c1) >= 4), f"Shadow candidate: {t1}({c1}) vs {t2}({c2})"

            # Resources check
            res_resp = await session.list_resources()
            res_uris = {str(r.uri) for r in res_resp.resources}
            assert res_uris == {"b2b://scoring/rubrics", "b2b://reference/scale-guide"}
            rubrics = await session.read_resource("b2b://scoring/rubrics")
            assert "GEO AI-Search Readiness Score" in rubrics.contents[0].text

            # Prompts check
            prompts_resp = await session.list_prompts()
            prompt_names = {p.name for p in prompts_resp.prompts}
            assert prompt_names == {"prospect_account_brief", "geo_fix_plan", "weekly_funding_pipeline"}
            rendered = await session.get_prompt("geo_fix_plan", arguments={"url": "https://python.org"})
            assert "audit_geo_ai_readiness" in rendered.messages[0].content.text


@pytest.mark.asyncio
async def test_mcp_stdio_empty_invalid_and_ssrf_tool_errors() -> None:
    async with stdio_client(_server_params()) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()

            # 1. Empty input rejection (schema min_length or runtime ValueError => is_error=True)
            res_empty_domain = await session.call_tool("audit_b2b_domain", {"target": ""})
            assert res_empty_domain.is_error is True

            res_empty_geo = await session.call_tool("audit_geo_ai_readiness", {"url": "   "})
            assert res_empty_geo.is_error is True

            res_empty_ats = await session.call_tool("fetch_ats_buying_intent_jobs", {"board": "   "})
            assert res_empty_ats.is_error is True

            # 2. SSRF protection across URL/domain/Shopify tools
            for tool_name, args in [
                ("audit_b2b_domain", {"target": "http://169.254.169.254/latest/meta-data/"}),
                ("audit_geo_ai_readiness", {"url": "http://127.0.0.1:8080/internal"}),
                ("inspect_shopify_catalog_diff", {"store_url": "http://localhost:3000"}),
                ("audit_geo_ai_readiness", {"url": "file:///etc/passwd"}),
            ]:
                res = await session.call_tool(tool_name, args)
                assert res.is_error is True, f"{tool_name} failed to reject {args}"
                err_text = res.content[0].text
                assert "SSRF_BLOCKED" in err_text or "Unsupported URL scheme" in err_text

            # 3. Logical validation error (min_price > max_price)
            res_bad_price = await session.call_tool(
                "inspect_shopify_catalog_diff",
                {"store_url": "allbirds.com", "min_price": 200.0, "max_price": 50.0},
            )
            assert res_bad_price.is_error is True
            assert "min_price" in res_bad_price.content[0].text
