# Rank #2 — MCP Directory & n8n Creator Hub Distribution Kit (5 Live Actors)

All entries point to `https://github.com/lovesongsong077-oss/b2b-data-mcp-actors` and monetized Apify MCP endpoints (`https://mcp.apify.com?tools=lafa800/...`). Once Muse obtains an Apify FirstPromoter referral code, run `python3 scripts/apply_affiliate_ref.py --fpr YOUR_CODE` before submitting n8n templates.

---

## 1. Free MCP Directories (Zero Cost, High Agent Discovery)

### A. Glama (`https://glama.ai/mcp/servers` → Submit MCP Server)
- **GitHub Repository URL**: `https://github.com/lovesongsong077-oss/b2b-data-mcp-actors`
- **Remote MCP Endpoint**: `https://mcp.apify.com?tools=lafa800/b2b-domain-contact-tech-verifier,lafa800/b2b-ats-buying-intent-jobs,lafa800/shopify-catalog-price-diff-monitor,lafa800/geo-ai-search-readiness-auditor,lafa800/us-form-d-funding-leads`
- **Category**: Data Enrichment / Web Intelligence / E-Commerce / SEO

### B. MCP.so (`https://mcp.so/submit`)
- **Type**: Remote MCP Server / GitHub Repo
- **GitHub Repository URL**: `https://github.com/lovesongsong077-oss/b2b-data-mcp-actors`
- **Homepage**: `https://lovesongsong077-oss.github.io/b2b-data-mcp-actors/`
- **Short Summary (≤140 chars)**: 5 zero-proxy Apify MCP tools: B2B domain/DMARC audit, ATS jobs, Shopify price diff, GEO/llms.txt audit, and US Form D funding leads.

### C. Smithery (`https://smithery.ai` → Submit Server via GitHub login)
- **Repository**: `lovesongsong077-oss/b2b-data-mcp-actors`
- **Vendor Remote URL**: `https://mcp.apify.com?tools=lafa800/b2b-domain-contact-tech-verifier,lafa800/b2b-ats-buying-intent-jobs,lafa800/shopify-catalog-price-diff-monitor,lafa800/geo-ai-search-readiness-auditor,lafa800/us-form-d-funding-leads`

### D. `punkpeye/awesome-mcp-servers` Pull Request (Exact Line to Add under `🔎 Search` or `📊 Data Platforms` / `🔗 Aggregators`)
- **PR Title**: `Add B2B Sales, E-Commerce & GEO Data MCP Toolkit (Apify)`
- **Exact Markdown Bullet**:
```markdown
- [lovesongsong077-oss/b2b-data-mcp-actors](https://github.com/lovesongsong077-oss/b2b-data-mcp-actors) 🐍 ☁️ - Five zero-proxy Apify MCP tools for B2B domain/MX/DMARC enrichment, unified Greenhouse/Lever/Ashby hiring-intent jobs, Shopify catalog price/stock diffing, GEO & `/llms.txt` technical audits, and US Form D startup funding leads.
```
- **Note**: Submit PR once Batch-2 Actors (`SKU-4`, `SKU-5`, `SKU-6`) flip to `isListed=true` on Apify Store so reviewers see all 5 public listings live.

### E. Official MCP Registry (`https://registry.modelcontextprotocol.io`)
- Schema manifest already committed at root: [`server.json`](../server.json) (`2025-12-11` schema).
- Publish via GitHub Actions (`mcp-publisher login github-oidc && mcp-publisher publish`) or locally (`mcp-publisher login github && mcp-publisher publish`).

---

## 2. n8n Creator Hub Submission Copy (3 Flagship Templates)

### Template 1: `04-form-d-funding-to-domain-audit-slack.json`
- **Title**: `Daily Fresh US Form D Startup Funding Leads to Slack (Zero Proxies)`
- **Category**: `Sales` / `Lead Generation`
- **Description**: Automatically pulls fresh US Form D startup funding filings every weekday morning using `lafa800/us-form-d-funding-leads`. Automatically excludes passive hedge funds, PE/VC funds, and REITs server-side before billing ($0 cost on filtered rows), scores each operating startup 0–100, and sends clean Slack/webhook lead cards with capital raised, executive names, state, and filing URL.
- **How to set up**: (1) Sign up for Apify ($5/mo free credits). (2) Add a Generic Header Auth credential (`Authorization: Bearer YOUR_APIFY_TOKEN`). (3) Paste your Slack Incoming Webhook URL and activate the schedule.

### Template 2: `05-shopify-price-drop-restock-diff-monitor.json`
- **Title**: `Automated Shopify Competitor Price Drop, Restock & New SKU Diff Monitor`
- **Category**: `E-Commerce` / `Market Research`
- **Description**: Monitors any list of Shopify stores every 6 hours without proxies or headless browsers via `lafa800/shopify-catalog-price-diff-monitor`. Uses chained `CATALOG_SNAPSHOT` diffing to emit exact `price_drop`, `price_increase`, `restocked`, `out_of_stock`, and `new` product flags, then alerts Slack/Discord when competitors discount by ≥15% or change stock status.
- **How to set up**: (1) Add Apify Header Auth credential. (2) Edit `storeUrls` in `Configure Monitored Stores`. (3) Optionally set `SHOPIFY_PREV_SNAPSHOT_URL` to chain incremental zero-duplicate diffs.

### Template 3: `06-bulk-geo-ai-search-llms-txt-auditor.json`
- **Title**: `Weekly Website GEO, AI Crawler (GPTBot/ClaudeBot) & /llms.txt Audit Digest`
- **Category**: `Marketing` / `SEO`
- **Description**: Audits your own sites and competitors every Monday for Generative Engine Optimization (GEO) and AI search visibility using `lafa800/geo-ai-search-readiness-auditor`. Evaluates RFC 9309 `robots.txt` access across 10 AI bots (`GPTBot`, `ClaudeBot`, `PerplexityBot`, `OAI-SearchBot`, `Google-Extended`), validates `/llms.txt` & `/llms-full.txt`, checks Schema.org JSON-LD and XML sitemaps, and sends prioritized fix alerts for any site scoring below 80/100.
- **How to set up**: (1) Add Apify Header Auth credential. (2) Replace `urls` in the Apify HTTP node with your target domains. (3) Set `SLACK_WEBHOOK_URL` and activate.
