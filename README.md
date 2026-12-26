# B2B Data & Buying-Intent MCP Toolkit (Apify Actors + n8n Workflows)

Zero-browser, strongly-typed B2B lead enrichment and ATS buying-intent data pipelines—ready for **Claude Desktop**, **Cursor**, **Manus**, **n8n**, **Clay**, and REST APIs via hosted **Apify MCP**.

## Included Tools

| Tool | Primary Event | Launch Price (Dec 2026) | Free-Row Guarantee | Apify Store |
| :--- | :--- | :---: | :--- | :--- |
| **B2B Domain Contact, Tech Stack & Email Auditor** | `domain-audited` | **$0.35 / 1,000 domains** (`$0.00035`) + `$0.00005` start | Invalid / NXDOMAIN / dead domains = **$0.00** | [Open Actor](https://apify.com/lafa800/b2b-domain-contact-tech-verifier) |
| **B2B Buying-Intent ATS Jobs Feed** (Greenhouse, Lever & Ashby) | `job-extracted` | **$0.30 / 1,000 jobs** (`$0.00030`) + `$0.00005` start | Filtered-out roles & 404 boards = **$0.00** | [Open Actor](https://apify.com/lafa800/b2b-ats-buying-intent-jobs) |

---

## Verified Market Benchmark (Snapshot: 2026-12-26, Apify Store Live API)

### 1) B2B Domain Enrichment + Deliverability + Tech Stack

| Capability / Tool | Observed Store Pricing (2026-12-26) | Notes |
| :--- | :---: | :--- |
| `akhil_rajesh/contact-details-scraper` | $1.00 / 1K | Website contacts only (no MX/SPF/DMARC or DNS SaaS stack) |
| `bounceverify/bounceverify-email-verifier` | $0.89 / 1K | Email verification only (no website contacts or tech stack) |
| Separate HTML tech detector | ~$2.00 / 1K | Often misses hidden DNS-TXT enterprise SaaS (`Atlassian`, `Slack`, `DocuSign`, `Notion`) |
| **Combined legacy 3-tool chain** | **~$3.89 / 1K** | 3 runs, 3 schemas, 3 maintenance points |
| **This Toolkit (`b2b-domain-contact-tech-verifier`)** | **$0.35 / 1K** | Public contacts + 35+ web & DNS-TXT SaaS + MX/SPF/DMARC score (0–100) + `/llms.txt` check in 1 pass (~55 MB RAM) |

### 2) Multi-ATS Buying-Intent Job Feeds (Greenhouse + Lever + Ashby)

| Tool | Observed Store Pricing (2026-12-26) | Bare Slug Auto-Discovery | Pre-Billing Server Filters |
| :--- | :---: | :---: | :---: |
| `yugenox/ats-jobs-search` | $2.00 / 1K | Varies | Limited |
| `factpipe/ats-jobs-feed` | $7.00 / 1K | Varies | Limited |
| **This Toolkit (`b2b-ats-buying-intent-jobs`)** | **$0.30 / 1K** | **Yes** (`"linear"` auto-probes all 3 ATS) | **Yes** (`keywordFilter`, `onlyWithSalary`, `remoteOnly`, `postedWithinDays` run BEFORE billing) |

---

## Quick Connect via Hosted Apify MCP (Zero Local Install)

Both Actors ship with JSON Schema Draft 2020-12 `dataset_schema.json` definitions so MCP clients inspect exact output fields before invoking.

### Hosted MCP Server URL (Both Tools)

```text
https://mcp.apify.com?tools=lafa800/b2b-domain-contact-tech-verifier,lafa800/b2b-ats-buying-intent-jobs
```

### Claude Desktop (`claude_desktop_config.json`) / Cursor (`mcp.json`)

See [`mcp-configs/claude_desktop_config.json`](./mcp-configs/claude_desktop_config.json) and [`mcp-configs/cursor_mcp.json`](./mcp-configs/cursor_mcp.json).

```json
{
  "mcpServers": {
    "b2b-data-mcp": {
      "url": "https://mcp.apify.com?tools=lafa800/b2b-domain-contact-tech-verifier,lafa800/b2b-ats-buying-intent-jobs",
      "headers": {
        "Authorization": "Bearer YOUR_APIFY_TOKEN"
      }
    }
  }
}
```

---

## Zero-Config REST API Quickstart

Send `{}` to run a live showcase sample immediately:

```bash
# 1. Domain Contact, Tech Stack & MX/SPF/DMARC Auditor
curl -X POST "https://api.apify.com/v2/acts/lafa800~b2b-domain-contact-tech-verifier/run-sync-get-dataset-items" \
  -H "Authorization: Bearer $APIFY_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"targets": ["apify.com", "linear.app", "stripe.com"], "maxContactPages": 2}'

# 2. Unified Greenhouse / Lever / Ashby Buying-Intent Jobs Feed
curl -X POST "https://api.apify.com/v2/acts/lafa800~b2b-ats-buying-intent-jobs/run-sync-get-dataset-items" \
  -H "Authorization: Bearer $APIFY_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"boards": ["greenhouse:anthropic", "ashby:linear", "lever:zoox"], "keywordFilter": ["AI", "Sales"], "onlyWithSalary": true}'
```

---

## Importable `n8n` Workflow Templates

1. [`01-b2b-domain-enrichment-deliverability.json`](./n8n-templates/01-b2b-domain-enrichment-deliverability.json) — Enrich incoming webhook/CRM domains and route `deliverabilityTier === "high"` leads automatically.
2. [`02-ats-buying-intent-slack-alerts.json`](./n8n-templates/02-ats-buying-intent-slack-alerts.json) — Daily schedule tracking target accounts hiring for specific tech stacks (`Snowflake`, `Salesforce`, `AI`) and pushing alerts.
3. [`03-ats-hiring-to-domain-enrichment-pipeline.json`](./n8n-templates/03-ats-hiring-to-domain-enrichment-pipeline.json) — End-to-end outbound signal pipeline: detect buying-intent roles (SKU-3) → verify company domain contacts & DMARC readiness (SKU-1).

---

## Pre-Configured Example Tasks (Live Landing Pages)

- [Verify B2B SaaS Domain Contacts, Tech Stack & DMARC](https://apify.com/lafa800/b2b-domain-contact-tech-verifier/examples/verify-b2b-saas-domains-mx-dmarc-tech-stack)
- [Audit Cold Email Domain MX, SPF & DMARC Readiness](https://apify.com/lafa800/b2b-domain-contact-tech-verifier/examples/audit-cold-email-domain-deliverability-mx-spf-dmarc)
- [Check Website `/llms.txt` AI Readiness & DNS SaaS Stack](https://apify.com/lafa800/b2b-domain-contact-tech-verifier/examples/check-website-llms-txt-and-dns-saas-stack)
- [Extract AI & Tech Jobs Across Greenhouse, Ashby & Lever](https://apify.com/lafa800/b2b-ats-buying-intent-jobs/examples/extract-ai-startup-jobs-greenhouse-ashby-lever)
- [Track B2B Tech Stack Buying-Intent Hiring Signals](https://apify.com/lafa800/b2b-ats-buying-intent-jobs/examples/track-b2b-tech-stack-buying-intent-hiring-signals)
- [Extract Remote Tech & GTM Jobs With Disclosed Salaries](https://apify.com/lafa800/b2b-ats-buying-intent-jobs/examples/scrape-remote-tech-jobs-with-disclosed-salary)

---

## Machine-Readable Agent Index

- [`llms.txt`](./llms.txt) — Structured summary for AI coding agents and LLM discovery crawlers.
- **Interactive Cost Calculator & Benchmark Page**: https://lovesongsong077-oss.github.io/b2b-data-mcp-actors/
- **GitHub Pages `llms.txt`**: https://lovesongsong077-oss.github.io/b2b-data-mcp-actors/llms.txt

## Disclaimer

Independent open templates & documentation for Apify Actors. Not affiliated with Greenhouse Software, Inc., Lever, Ashby, Inc., or any third-party SaaS vendor detected in public DNS/HTML signals.
