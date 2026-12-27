# B2B Sales, E-Commerce & GEO Data MCP Toolkit (Apify)

> **5 zero-proxy, zero-browser data Actors & MCP tools** for AI agents (Claude Desktop, Cursor, Windsurf), n8n/Make automations, RevOps, e-commerce monitoring, and SEO/GEO teams. Pay only for clean matched records — **$0.00 on invalid targets, filtered rows, and dead domains.**

[![Live Showcase](https://img.shields.io/badge/Live_Docs-GitHub_Pages-0f172a?style=flat-square)](https://lovesongsong077-oss.github.io/b2b-data-mcp-actors/)
[![llms.txt](https://img.shields.io/badge/AI_Discovery-llms.txt-10b981?style=flat-square)](https://lovesongsong077-oss.github.io/b2b-data-mcp-actors/llms.txt)
[![Daily Ops](https://img.shields.io/badge/Ops_Ledger-Daily_Auto--Check-2563eb?style=flat-square)](./ops/latest_status.json)

---

## 5 Live Tools at a Glance

| SKU | Tool / Apify Store Link | What It Extracts | Pay-Per-Event Price | Zero-Cost Guardrail |
|---|---|---|---|---|
| **SKU-1** | [B2B Domain Contact, Tech Stack & Email Auditor](https://apify.com/lafa800/b2b-domain-contact-tech-verifier) | Public emails, social links, 35+ web & DNS SaaS tech signals, MX/SPF/DMARC deliverability score, `/llms.txt` | **`$0.35 / 1,000`** valid domains | `$0` on dead/NXDOMAIN |
| **SKU-3** | [B2B Buying-Intent ATS Jobs Feed](https://apify.com/lafa800/b2b-ats-buying-intent-jobs) | Unified Greenhouse, Lever & Ashby job boards with auto-slug detection, normalized salaries & 40+ tech buying-intent signals | **`$0.30 / 1,000`** matched jobs | `$0` on filtered/404 boards |
| **SKU-4** | [Shopify Catalog, Inventory & Price Diff Monitor](https://apify.com/lafa800/shopify-catalog-price-diff-monitor) | Storefront products, variants, discounts + built-in `CATALOG_SNAPSHOT` diffing (`price_drop`, `restocked`, `out_of_stock`, `new`, `removed`) | **`$1.00 / 1,000`** matched products | `$0` on non-Shopify/unchanged |
| **SKU-5** | [GEO, AI Search Readiness & `llms.txt` Auditor](https://apify.com/lafa800/geo-ai-search-readiness-auditor) | Deterministic 0–100 GEO score: 10 AI crawlers in `robots.txt` (`GPTBot`, `ClaudeBot`, `PerplexityBot`), `/llms.txt`, JSON-LD Schema.org, sitemap & fix checklist | **`$2.50 / 1,000`** audited sites | `$0` on dead URLs |
| **SKU-6** | [US Form D Startup Funding & Private Placement Leads](https://apify.com/lafa800/us-form-d-funding-leads) | Live US Form D XML filings: offering & raised USD, founder/executive roster, industry, phone, state & B2B lead score | **`$3.00 / 1,000`** qualified leads | `$0` on excluded hedge/PE funds |

---

## 1-Click MCP Integration (Claude Desktop / Cursor / Windsurf)

Connect all 5 tools at once through Apify's hosted Streamable-HTTP MCP server:

```json
{
  "mcpServers": {
    "b2b-data-mcp-suite": {
      "url": "https://mcp.apify.com?tools=lafa800/b2b-domain-contact-tech-verifier,lafa800/b2b-ats-buying-intent-jobs,lafa800/shopify-catalog-price-diff-monitor,lafa800/geo-ai-search-readiness-auditor,lafa800/us-form-d-funding-leads",
      "headers": {
        "Authorization": "Bearer YOUR_APIFY_TOKEN"
      }
    }
  }
}
```

- Ready-to-copy client configs: [`mcp-configs/claude_desktop_config.json`](./mcp-configs/claude_desktop_config.json) · [`mcp-configs/cursor_mcp.json`](./mcp-configs/cursor_mcp.json)
- Official MCP Registry manifest: [`server.json`](./server.json)
- AI agent machine-readable index: [`llms.txt`](./llms.txt)

---

## 6 Ready-to-Import n8n Workflow Templates

Import any JSON directly into n8n (`Workflows → Import from File`) and connect a single Apify Header Auth credential (`Authorization: Bearer YOUR_APIFY_TOKEN`):

1. [`01-b2b-domain-enrichment-deliverability.json`](./n8n-templates/01-b2b-domain-enrichment-deliverability.json) — Webhook B2B Domain, Tech Stack & DMARC Deliverability Enrichment (`SKU-1`)
2. [`02-ats-buying-intent-slack-alerts.json`](./n8n-templates/02-ats-buying-intent-slack-alerts.json) — Daily Greenhouse/Lever/Ashby Hiring-Intent Slack Alerts (`SKU-3`)
3. [`03-ats-hiring-to-domain-enrichment-pipeline.json`](./n8n-templates/03-ats-hiring-to-domain-enrichment-pipeline.json) — Chained ATS Hiring Intent → Domain Contact & Tech Enrichment (`SKU-3 → SKU-1`)
4. [`04-form-d-funding-to-domain-audit-slack.json`](./n8n-templates/04-form-d-funding-to-domain-audit-slack.json) — Weekday Fresh US Form D Startup Funding Leads → High-Score B2B Slack Alert (`SKU-6`)
5. [`05-shopify-price-drop-restock-diff-monitor.json`](./n8n-templates/05-shopify-price-drop-restock-diff-monitor.json) — Every-6h Shopify Competitor Price Drop, Restock & New-SKU Diff Monitor (`SKU-4`)
6. [`06-bulk-geo-ai-search-llms-txt-auditor.json`](./n8n-templates/06-bulk-geo-ai-search-llms-txt-auditor.json) — Weekly Website GEO, AI Crawler & `/llms.txt` Readiness Digest (`SKU-5`)

---

## 12 Zero-Config SEO Public Task Presets

- **Domain & Deliverability**: [SaaS Tech & DMARC Audit](https://apify.com/lafa800/b2b-domain-contact-tech-verifier/examples/saas-tech-dmarc-audit) · [B2B Email Deliverability Check](https://apify.com/lafa800/b2b-domain-contact-tech-verifier/examples/b2b-email-deliverability-check) · [AI Readiness llms.txt Audit](https://apify.com/lafa800/b2b-domain-contact-tech-verifier/examples/ai-readiness-llms-txt-audit)
- **ATS Buying Intent**: [AI & Data Engineering Jobs](https://apify.com/lafa800/b2b-ats-buying-intent-jobs/examples/ai-data-engineering-jobs) · [Remote SaaS Sales Roles](https://apify.com/lafa800/b2b-ats-buying-intent-jobs/examples/remote-saas-sales-roles) · [Security & Compliance Hiring](https://apify.com/lafa800/b2b-ats-buying-intent-jobs/examples/security-compliance-hiring)
- **Shopify Price Diff**: [Competitor Price Drop Monitor](https://apify.com/lafa800/shopify-catalog-price-diff-monitor/examples/shopify-price-drop-monitor) · [In-Stock Catalog Exporter](https://apify.com/lafa800/shopify-catalog-price-diff-monitor/examples/shopify-in-stock-catalog-export)
- **GEO & AI Search**: [Bulk `/llms.txt` & AI Bot Checker](https://apify.com/lafa800/geo-ai-search-readiness-auditor/examples/llms-txt-ai-crawler-checker) · [GEO Score Benchmark](https://apify.com/lafa800/geo-ai-search-readiness-auditor/examples/geo-ai-search-readiness-benchmark)
- **US Form D Funding**: [Tech & Biotech Startup Leads](https://apify.com/lafa800/us-form-d-funding-leads/examples/us-tech-startup-form-d-leads) · [\$1M+ Seed/Private Placement Leads](https://apify.com/lafa800/us-form-d-funding-leads/examples/us-million-dollar-seed-filings)

---

## Daily Automated Health & Metrics Ledger

GitHub Actions polls the public Apify v2 API daily (`.github/workflows/daily-ops.yml`) and appends live uptime, failure rate, and user telemetry to [`ops/experiment_log.csv`](./ops/experiment_log.csv) and [`ops/latest_status.json`](./ops/latest_status.json).

## License

MIT — see [`LICENSE`](./LICENSE).
