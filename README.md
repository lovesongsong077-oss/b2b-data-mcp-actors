# B2B Sales, E-Commerce & GEO Intelligence MCP Server (`b2b-data-mcp`)

> **A standalone, zero-API-key, open-source Model Context Protocol (MCP) server** written in Python 3.12 (`mcp >= 2.0`). Runs locally over **`stdio`** or **`streamable-http`** (or in Docker) with **no paid API keys, no headless browser, and no external proxy required.**

[![License: MIT](https://img.shields.io/badge/License-MIT-10b981?style=flat-square)](./LICENSE)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776ab?style=flat-square)](./pyproject.toml)
[![MCP Protocol](https://img.shields.io/badge/MCP-stdio%20%7C%20Streamable%20HTTP-0f172a?style=flat-square)](./src/b2b_data_mcp/server.py)
[![Docker Ready](https://img.shields.io/badge/Docker-Non--Root%20Slim-2563eb?style=flat-square)](./Dockerfile)

---

## Why This MCP Server?

Generic `fetch` tools only return raw HTML. `b2b-data-mcp` runs **5 deterministic, read-only public-intelligence engines** directly inside your MCP client (Claude Desktop, Claude Code, Cursor, Windsurf, VS Code, or Glama):

- **Zero API keys, zero credit card, zero browser**: Runs 100% locally on pure Python (`mcp`, `httpx`, `beautifulsoup4`, `dnspython`, `pydantic`).
- **Deployable Fix Packs, not just raw JSON**:
  - `audit_geo_ai_readiness` **live-simulates 6 AI crawler HTTP requests** (`GPTBot`, `OAI-SearchBot`, `ClaudeBot`, `PerplexityBot`, `Google-Extended`, `Googlebot`) vs Chrome baseline to catch silent Cloudflare/Fastly WAF blocks, audits multi-page AEO citability & Schema.org required fields, and **auto-generates ready-to-deploy `/llms.txt`, `robots.txt` patches, `Schema.org` JSON-LD, and Cloudflare WAF allowlist rules** (see our [2027 15-Site SaaS GEO Live Benchmark](./benchmarks/geo-2027-saas-benchmark.md); for multi-site batch runs, competitor gap tables, and white-label print-to-PDF HTML agency reports, use our [Hosted Apify GEO v3.0 Actor](https://apify.com/lafa800/geo-ai-search-readiness-auditor)).
  - `audit_b2b_domain` runs live DNS `MX`/`SPF`/`DMARC` checks, fingerprints 35+ SaaS technologies, extracts public contacts, and **generates ready-to-paste DNS TXT fix records**.
- **Typed `outputSchema` + MCP Annotations**: Every tool declares `readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, `openWorldHint: true`, and emits typed `structuredContent`.
- **Built-in SSRF Protection**: Blocks private RFC 1918 networks, loopback (`127.0.0.1`/`::1`), link-local/cloud metadata (`169.254.169.254`), non-HTTP(S) schemes, and hostile HTTP redirects to private IPs.

---

## Quick Start

### Option 1: Install & Run Locally (Python 3.11+)

```bash
git clone https://github.com/lovesongsong077-oss/b2b-data-mcp-actors.git
cd b2b-data-mcp-actors
python3 -m venv .venv
source .venv/bin/activate
pip install -e .

# Start over stdio (default for MCP clients)
b2b-data-mcp

# Or start over Streamable HTTP on http://127.0.0.1:8000/mcp
b2b-data-mcp --transport streamable-http --host 127.0.0.1 --port 8000
```

### Option 2: Run with Docker (No Local Python Needed)

```bash
docker build -t b2b-data-mcp .

# Stdio mode (for Claude Desktop, Cursor, Glama, MCP Inspector)
docker run -i --rm b2b-data-mcp

# Streamable HTTP mode
docker run -p 8000:8000 --rm b2b-data-mcp --transport streamable-http --host 0.0.0.0 --port 8000
```

---

## MCP Client Configuration

### Claude Desktop (`claude_desktop_config.json`)

Using local install (see [`mcp-configs/claude_desktop_config.json`](./mcp-configs/claude_desktop_config.json)):

```json
{
  "mcpServers": {
    "b2b-data-mcp": {
      "command": "b2b-data-mcp"
    }
  }
}
```

Or using Docker (zero local Python dependencies):

```json
{
  "mcpServers": {
    "b2b-data-mcp": {
      "command": "docker",
      "args": ["run", "-i", "--rm", "b2b-data-mcp"]
    }
  }
}
```

### Cursor (`.cursor/mcp.json`) & Claude Code

- Ready-to-copy Cursor config: [`mcp-configs/cursor_mcp.json`](./mcp-configs/cursor_mcp.json)
- Claude Code CLI:
  ```bash
  claude mcp add b2b-data-mcp -- b2b-data-mcp
  ```

---

## Exposed MCP Primitives

### 5 Tools (All Read-Only · Zero API Keys · Typed `outputSchema`)

| Tool Name | Purpose | Key Outputs | Auth / Rate Guardrails |
|---|---|---|---|
| `audit_b2b_domain` | Verify a B2B company domain, URL, or business email via live DNS (`MX`/`SPF`/`DMARC`/TXT) & public web pages | Deliverability score (0–100), **copy-paste DNS TXT fix records**, 35+ web/DNS SaaS technologies, public emails & socials | No API key · SSRF-protected · never sends test emails |
| `audit_geo_ai_readiness` | Audit website GEO / AI-search visibility across 10 AI crawlers, `/llms.txt`, `sitemap.xml`, JSON-LD, and CSR/SPA risk | 0–100 score (A+ to F), **`generatedLlmsTxt`**, **`generatedRobotsTxtPatch`**, **`generatedJsonLd`**, `executiveAuditMarkdown` | No API key · static HTTPS only · SSRF-protected |
| `fetch_ats_buying_intent_jobs` | Fetch public job boards from Greenhouse, Lever, or Ashby (supports bare slug auto-detection) | Normalized jobs, parsed salaries, department/seniority, **40+ tech buying-intent signals** (`topTechSignals`) | No API key · official public ATS JSON APIs only · cap 50 jobs/call |
| `inspect_shopify_catalog_diff` | Inspect a public Shopify storefront's products, discounts, and inventory via `/products.json` + `/meta.json` | Variant prices, discounts, stock status, **`diffStatus`** (`price_drop`, `restocked`, `out_of_stock`, `new`, `removed`) + `nextSnapshot` | No API key · SSRF-protected · cap 100 SKUs/call |
| `search_sec_form_d_filings` | Query live US SEC EDGAR Form D private-placement XML filings | Offering & raised USD, executive/founder roster, industry, state, phone, **0–100 B2B startup lead score**, auto-excludes hedge/PE funds | No API key · compliant SEC User-Agent · built-in `<=4.5 req/s` limiter · cap 25 filings/call |

### 2 Read-Only Resources

- `b2b://scoring/rubrics` — Full point-by-point deterministic scoring formulas for GEO readiness, email deliverability, and SEC Form D lead scoring.
- `b2b://reference/scale-guide` — Local interactive limits vs optional bulk automation options.

### 3 Workflow Prompts

- `prospect_account_brief(domain, ats_board="")` — Combines domain deliverability, GEO readiness, and ATS hiring into an evidence-backed B2B account brief.
- `geo_fix_plan(url)` — Audits a site and turns the generated `llms.txt`, `robots.txt` patch, and JSON-LD into a developer PR checklist.
- `weekly_funding_pipeline(days_back="7", min_raised_usd="500000")` — Queries recent non-fund SEC Form D filings and ranks top US startups.

---

## Example Tool Inputs & Verified Outputs

### 1. `audit_geo_ai_readiness` — Input & Excerpt of Live Output (`python.org`)

```json
// Tool call arguments
{
  "url": "https://python.org",
  "generate_fix_pack": true,
  "max_discovery_pages": 4
}
```

```json
{
  "status": "ok",
  "domain": "python.org",
  "geoScore": 61,
  "geoGrade": "C",
  "scoreBreakdown": { "aiCrawler": 25, "llmsTxt": 0, "structuredData": 14, "citationContent": 22 },
  "csrRiskLevel": "low",
  "discoveredSubpagesCount": 4,
  "generatedLlmsTxt": "# Python\n\n> The official home of the Python Programming Language\n\n## Core Pages\n...",
  "generatedRobotsTxtPatch": "User-agent: GPTBot\nAllow: /\n...",
  "generatedJsonLd": { "@context": "https://schema.org", "@graph": [{ "@type": "Organization" }, { "@type": "WebSite" }] }
}
```

### 2. `audit_b2b_domain` — Input & Excerpt of Live Output (`stripe.com`)

```json
// Tool call arguments
{ "target": "stripe.com", "max_contact_pages": 1 }
```

```json
{
  "status": "ok",
  "domain": "stripe.com",
  "emailProvider": "Google Workspace",
  "hasMx": true,
  "hasSpf": true,
  "hasDmarc": true,
  "deliverabilityScore": 100,
  "deliverabilityTier": "high",
  "techStack": ["Apple Business", "Atlassian Cloud", "DocuSign", "Google Analytics 4", "Google Workspace", "Microsoft 365"],
  "dnsFixRecommendations": []
}
```

### 3. `search_sec_form_d_filings` — Input & Excerpt of Live Output

```json
// Tool call arguments
{ "days_back": 14, "max_results": 3, "exclude_pooled_funds": true, "exclude_spv_and_real_estate": true }
```

```json
{
  "status": "ok",
  "totalEftsHits": 2701,
  "filings": [
    {
      "companyName": "Small Step, Inc.",
      "entityClassification": "operating_startup",
      "roundStage": "SAFE / Convertible Bridge",
      "industryGroup": "Other Technology",
      "totalAmountSoldUsd": 2090000.0,
      "isPooledInvestmentFund": false,
      "leadScore": 80
    }
  ]
}
```

---

## Configuration (All Optional)

This server requires **zero environment variables** to start or run all 5 tools. Optional overrides:

| Environment Variable | Default | Purpose |
|---|---|---|
| `MCP_TRANSPORT` | `stdio` | Transport mode: `stdio`, `streamable-http`, or `sse` |
| `MCP_HOST` | `127.0.0.1` | Bind host for HTTP/SSE transport (`0.0.0.0` in Docker) |
| `MCP_PORT` | `8000` | Bind port for HTTP/SSE transport |
| `SEC_EDGAR_USER_AGENT` | `OpenB2BDataMCP contact@b2b-data-mcp-actors.example` | Custom SEC-compliant `AppName email` User-Agent header |
| `B2B_MCP_LOG_LEVEL` | `WARNING` | Logging verbosity sent strictly to `stderr` |

---

## Security & Privacy Model

- **Read-only & stateless**: Performs zero local filesystem writes and zero state mutations on remote sites.
- **No credential access**: Never reads `~/.ssh`, cloud credential directories, browser cookies, or environment secrets.
- **Strict SSRF protection** ([`src/b2b_data_mcp/security.py`](./src/b2b_data_mcp/security.py)): Rejects non-HTTP(S) schemes, direct IP literals, `localhost`/`*.internal`, private/loopback/link-local DNS resolutions, and redirects pointing to non-public IPs.
- **Clean stdio framing**: All logs write exclusively to `stderr`; `stdout` carries strictly JSON-RPC 2.0 frames.

---

## Testing & Verification

```bash
pip install -e ".[dev]"

# Fast deterministic protocol, TDQS schema, SSRF, and error-handling suite (offline-safe)
pytest -v tests/test_mcp_protocol.py

# Full live-network end-to-end suite over real MCP stdio client-server transport
pytest -v tests/test_mcp_live_e2e.py
```

---

## Scaling to 1,000+ Targets & Scheduled Automations (Optional)

The local MCP server above is designed for interactive, single-target agent runs with zero API keys. If you need scheduled daily/weekly bulk pipelines across hundreds or thousands of domains, stores, or filings:

- **n8n Workflow Templates** ([`n8n-templates/`](./n8n-templates/)): Includes the 48-node [`flagship-01-b2b-funding-signals-deal-flow-analyst.json`](./n8n-templates/flagship-01-b2b-funding-signals-deal-flow-analyst.json) using native n8n Data Tables + AI Deal-Flow Analyst.
- **Companion Cloud Actors (Apify Pay-Per-Event)**:
  - [B2B Domain Contact, Tech Stack & Email Auditor](https://apify.com/lafa800/b2b-domain-contact-tech-verifier)
  - [GEO, AI Search Readiness & `llms.txt` Auditor](https://apify.com/lafa800/geo-ai-search-readiness-auditor)
  - [B2B Buying-Intent ATS Jobs Feed](https://apify.com/lafa800/b2b-ats-buying-intent-jobs)
  - [Shopify Catalog, Inventory & Price Diff Monitor](https://apify.com/lafa800/shopify-catalog-price-diff-monitor)
  - [US Form D Startup Funding & Private Placement Leads](https://apify.com/lafa800/us-form-d-funding-leads)
- Optional hosted remote config: [`mcp-configs/apify_hosted_remote.json`](./mcp-configs/apify_hosted_remote.json)

---

## License

MIT — see [`LICENSE`](./LICENSE).
