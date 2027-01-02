# GEO & AI Search Readiness (v3.0) — Cross-Site Benchmark Report

## Fleet Overview
- **Websites Audited (Billable)**: `13` (`2` unreachable/WAF-blocked skipped at `$0.00`)
- **Average GEO Score**: `88.7/100` · **Average Site-Wide AEO Citability**: `68.4/100`
- **`/llms.txt` Adoption**: `84.6%` · **JSON-LD Adoption**: `84.6%`
- **Robots.txt vs Live AI-Bot Discrepancies Caught**: `0`

## Head-to-Head Ranking
| Rank | Domain | Role | GEO Score | Grade | AEO Avg | Live Bots | Pages | `/llms.txt` | CSR Risk | Top Priority Action |
|---:|---|---|---:|---|---:|---|---:|---|---|---|
| 1 | `supabase.com` | primary | **100** | A+ | 79.6 | 6/6 | 5 | Valid | low | All core checks passed |
| 2 | `www.atlassian.com` | primary | **100** | A+ | 43.8 | 6/6 | 5 | Valid | low | All core checks passed |
| 3 | `zapier.com` | primary | **100** | A+ | 86.8 | 6/6 | 5 | Valid | low | All core checks passed |
| 4 | `www.cloudflare.com` | primary | **96** | A+ | 53.6 | 6/6 | 5 | Valid | low | Use one primary <h1> and structured <h2>/<h3> subsections matching buyer questions. |
| 5 | `apify.com` | primary | **95** | A+ | 88.8 | 6/6 | 5 | Valid | low | Add /llms-full.txt with consolidated plain-Markdown docs for single-shot RAG retrieval. |
| 6 | `vercel.com` | primary | **95** | A+ | 74.2 | 6/6 | 5 | Valid | low | Add /llms-full.txt with consolidated plain-Markdown docs for single-shot RAG retrieval. |
| 7 | `www.hubspot.com` | primary | **95** | A+ | 40.2 | 6/6 | 5 | Valid | low | Add /llms-full.txt with consolidated plain-Markdown docs for single-shot RAG retrieval. |
| 8 | `www.datadoghq.com` | primary | **95** | A+ | 73.6 | 6/6 | 5 | Valid | low | Add /llms-full.txt with consolidated plain-Markdown docs for single-shot RAG retrieval. |
| 9 | `stripe.com` | primary | **91** | A+ | 62.6 | 6/6 | 5 | Valid | low | Add /llms-full.txt with consolidated plain-Markdown docs for single-shot RAG retrieval. |
| 10 | `www.shopify.com` | primary | **87** | A | 70.0 | 6/6 | 5 | Valid | low | Embed valid JSON-LD Schema.org markup (ready-to-paste @graph provided in generatedJsonLd). |
| 11 | `linear.app` | primary | **82** | A | 68.6 | 6/6 | 5 | Valid | low | Embed valid JSON-LD Schema.org markup (ready-to-paste @graph provided in generatedJsonLd). |
| 12 | `python.org` | primary | **59** | C | 72.4 | 6/6 | 5 | Missing | low | Deploy /llms.txt at the domain root so AI agents index pricing, docs, and core pages (ready-to-deploy file provided in generatedLlmsTxt). |
| 13 | `www.figma.com` | primary | **58** | C | 75.4 | 1/6 | 5 | Missing | low | Multiple core AI crawlers are blocked in /robots.txt (Claude-SearchBot, ClaudeBot, GPTBot, Google-Extended, OAI-SearchBot, PerplexityBot), preventing AI search indexing. |

## Unreachable / WAF-Blocked Targets ($0 Charged)
- `https://www.reddit.com` — `WAF_BLOCKED_HTTP_403`
- `https://www.nytimes.com` — `WAF_BLOCKED_HTTP_403` (Edge: Fastly; WAF allowlist patch included)

_Deliverables saved in Key-Value Store: `GEO_CLIENT_REPORT` (white-label print-to-PDF HTML), `GEO_FIX_PACK` (ready `/llms.txt` + `robots.txt` + JSON-LD + WAF rules), and `GEO_BENCHMARK_SUMMARY`._
