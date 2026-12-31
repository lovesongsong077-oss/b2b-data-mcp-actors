# MCP Directory & Glama Submission Guide (`b2b-data-mcp` v2.0)

This repository is a **standalone, zero-API-key open-source Python MCP server** (`stdio` and `streamable-http`, with root `Dockerfile` and `glama.json`). Companion Apify Actors and n8n workflows are optional bulk-scaling integrations.

---

## 1. Glama (`https://glama.ai/mcp/servers`) — Resubmission Checklist

- **Submission lane**: Open-source MCP Server (`Add MCP Server` → GitHub Repository URL)
- **GitHub Repository URL**: `https://github.com/lovesongsong077-oss/b2b-data-mcp-actors`
- **Display Name**: `B2B Sales, E-Commerce & GEO Intelligence MCP Server`
- **Short Description**: `Standalone zero-API-key Python MCP server for B2B domain/DMARC audits, GEO/AI-search readiness with deployable llms.txt & JSON-LD fix packs, ATS buying-intent jobs, Shopify catalog price/stock diffs, and US SEC Form D startup funding.`
- **Root `glama.json`**: Present (`maintainers: ["lovesongsong077-oss"]`)
- **Root `Dockerfile`**: Present (`python:3.12-slim`, non-root `mcpuser`, `ENTRYPOINT ["b2b-data-mcp"]`, zero required env vars)
- **License**: `MIT` in both `LICENSE` and `pyproject.toml`
- **Expected Introspection Output (0 API keys)**:
  - **5 Tools** (all `readOnlyHint=true`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=true`, typed `outputSchema`, 100% parameter description coverage, `invocationCost <= 1`, 0 shadowing candidates):
    1. `audit_b2b_domain`
    2. `audit_geo_ai_readiness`
    3. `fetch_ats_buying_intent_jobs`
    4. `inspect_shopify_catalog_diff`
    5. `search_sec_form_d_filings`
  - **2 Resources**: `b2b://scoring/rubrics`, `b2b://reference/scale-guide`
  - **3 Prompts**: `prospect_account_brief`, `geo_fix_plan`, `weekly_funding_pipeline`
- **If configuring Glama `Admin → Dockerfile` manually**:
  - Build steps: `pip install --no-cache-dir .`
  - Start command (stdio wrapped by `mcp-proxy` on Glama): `b2b-data-mcp` (or `python -u -m b2b_data_mcp --transport stdio`)
  - Environment variables required: **None** (optional: `SEC_EDGAR_USER_AGENT`)

---

## 2. Other Free MCP Directories

### A. `punkpeye/awesome-mcp-servers` Pull Request
- **PR Title**: `Add b2b-data-mcp — Standalone B2B, E-Commerce & GEO Intelligence MCP Server`
- **Markdown Bullet**:
```markdown
- [lovesongsong077-oss/b2b-data-mcp-actors](https://github.com/lovesongsong077-oss/b2b-data-mcp-actors) 🐍 🏠 - Standalone, zero-API-key MCP server (stdio/HTTP/Docker) exposing 5 deterministic intelligence tools: B2B domain/DMARC audits with DNS fix records, GEO/AI-search readiness audits with deployable `/llms.txt` & JSON-LD fix packs, Greenhouse/Lever/Ashby buying-intent jobs, Shopify catalog price/stock diffing, and US SEC Form D startup funding leads.
```

### B. MCP.so (`https://mcp.so/submit`) & PulseMCP
- **GitHub Repository URL**: `https://github.com/lovesongsong077-oss/b2b-data-mcp-actors`
- **Short Summary**: `Zero-API-key Python MCP server for B2B domain/DMARC audits, GEO/llms.txt fix packs, ATS hiring signals, Shopify price diffs, and SEC Form D leads.`
