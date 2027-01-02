"""Standalone, zero-API-key MCP server for B2B, E-Commerce & GEO web intelligence.

Supports stdio (default, for Claude Desktop, Cursor, VS Code, Glama) and
Streamable HTTP (`--transport streamable-http`) transports via the official
Python MCP SDK (mcp >= 2.0).
"""

from __future__ import annotations

import argparse
import asyncio
import logging
import os
import sys
from collections import Counter
from typing import Annotated, Any, Literal

import dns.asyncresolver
import httpx
from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations
from pydantic import Field

from b2b_data_mcp import __version__
from b2b_data_mcp.engines import (
    ats_engine,
    domain_auditor,
    formd_engine,
    geo_auditor,
    shopify_engine,
)
from b2b_data_mcp.models import (
    AtsBoardResult,
    AtsJobItem,
    DnsFixRecord,
    DomainAuditResult,
    FormDFilingItem,
    GeoAuditResult,
    SecFormDSearchResult,
    ShopifyCatalogResult,
    ShopifyProductItem,
)
from b2b_data_mcp.security import assert_public_network_target

# Keep stdout 100% clean for MCP stdio JSON-RPC frames; log exclusively to stderr.
logging.basicConfig(
    level=os.environ.get("B2B_MCP_LOG_LEVEL", "WARNING").upper(),
    stream=sys.stderr,
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)
logger = logging.getLogger("b2b_data_mcp")

DEFAULT_HTTP_UA = f"B2BDataMCP/{__version__} (+https://github.com/lovesongsong077-oss/b2b-data-mcp-actors)"
DEFAULT_SEC_UA = os.environ.get(
    "SEC_EDGAR_USER_AGENT",
    "OpenB2BDataMCP contact@b2b-data-mcp-actors.example",
)

SERVER_INSTRUCTIONS = (
    "B2B, E-Commerce & GEO Intelligence MCP Server. All 5 tools are read-only, "
    "require zero API keys, and query live public DNS, web, ATS, Shopify, and SEC EDGAR "
    "endpoints with deterministic scoring. Choose the narrowest tool for the user's "
    "question: audit_b2b_domain for email deliverability/contacts/tech stack, "
    "audit_geo_ai_readiness for AI-crawler/llms.txt/JSON-LD audits and deployable fixes, "
    "fetch_ats_buying_intent_jobs for Greenhouse/Lever/Ashby hiring signals, "
    "inspect_shopify_catalog_diff for Shopify pricing/inventory diffs, and "
    "search_sec_form_d_filings for fresh US SEC Form D startup funding leads."
)

mcp = MCPServer(
    name="b2b-data-mcp",
    title="B2B Sales, E-Commerce & GEO Intelligence MCP Server",
    description=(
        "Standalone, zero-API-key MCP server for B2B domain deliverability & tech-stack "
        "audits, GEO/AI-search readiness audits with deployable fix packs, ATS buying-intent "
        "job feeds, Shopify catalog price/stock diffs, and US SEC EDGAR Form D startup funding."
    ),
    instructions=SERVER_INSTRUCTIONS,
    website_url="https://lovesongsong077-oss.github.io/b2b-data-mcp-actors/",
    version=__version__,
    log_level="WARNING",
)


async def _validate_public_target(raw_input: str) -> str:
    """Validate public network target and raise MCP ToolError with exact diagnostic text."""
    try:
        return await assert_public_network_target(raw_input)
    except ValueError as exc:
        raise ToolError(str(exc)) from exc


async def _ssrf_request_hook(request: httpx.Request) -> None:
    """Block redirects or requests to private, loopback, or cloud metadata networks."""
    await _validate_public_target(str(request.url))


def _make_public_http_client(timeout_secs: float = 15.0) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        headers={
            "User-Agent": DEFAULT_HTTP_UA,
            "Accept": "text/html,application/xhtml+xml,application/json,text/plain;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9",
        },
        timeout=httpx.Timeout(timeout_secs, connect=min(8.0, timeout_secs)),
        follow_redirects=True,
        max_redirects=5,
        event_hooks={"request": [_ssrf_request_hook]},
    )


def _build_dns_fix_recommendations(
    domain: str,
    *,
    has_mx: bool,
    has_spf: bool,
    spf_strictness: str,
    has_dmarc: bool,
    dmarc_policy: str,
    email_provider: str,
) -> list[DnsFixRecord]:
    """Generate copy-paste DNS TXT remediation records for missing/weak SPF or DMARC."""
    recs: list[DnsFixRecord] = []
    if not has_mx:
        return recs

    if not has_spf:
        include_hint = ""
        if email_provider == "Google Workspace":
            include_hint = "include:_spf.google.com "
        elif email_provider == "Microsoft 365":
            include_hint = "include:spf.protection.outlook.com "
        elif email_provider == "Zoho Mail":
            include_hint = "include:zoho.com "
        elif email_provider == "Proton Mail":
            include_hint = "include:_spf.protonmail.ch "
        recs.append(
            DnsFixRecord(
                recordType="TXT",
                host="@",
                recommendedValue=f"v=spf1 {include_hint}~all".replace("  ", " "),
                reason=(
                    f"No SPF record found on {domain}; add an authorized-sender TXT record "
                    "to reduce spam-folder placement and domain spoofing."
                ),
            )
        )
    elif spf_strictness in ("neutral", "permissive"):
        recs.append(
            DnsFixRecord(
                recordType="TXT",
                host="@",
                recommendedValue="Replace '?all' or '+all' with '~all' (softfail) or '-all' (hardfail) in your existing v=spf1 record.",
                reason=(
                    f"Existing SPF record uses '{spf_strictness}', which does not instruct "
                    "receiving mail servers to flag unauthorized senders."
                ),
            )
        )

    if not has_dmarc:
        recs.append(
            DnsFixRecord(
                recordType="TXT",
                host="_dmarc",
                recommendedValue=f"v=DMARC1; p=quarantine; pct=100; rua=mailto:dmarc@{domain}; adkim=r; aspf=r",
                reason=(
                    f"No _dmarc.{domain} TXT record found; publishing DMARC is required by "
                    "major inbox providers (Google/Yahoo) and prevents impersonation."
                ),
            )
        )
    elif dmarc_policy == "none":
        recs.append(
            DnsFixRecord(
                recordType="TXT",
                host="_dmarc",
                recommendedValue=f"v=DMARC1; p=quarantine; pct=100; rua=mailto:dmarc@{domain}; adkim=r; aspf=r",
                reason=(
                    "DMARC is currently in monitor-only mode (p=none); upgrade to p=quarantine "
                    "or p=reject after verifying legitimate senders pass SPF/DKIM."
                ),
            )
        )

    return recs


# ---------------------------------------------------------------------------
# Tool 1: audit_b2b_domain
# ---------------------------------------------------------------------------
@mcp.tool(
    name="audit_b2b_domain",
    title="Audit B2B Domain Contacts, Tech Stack & Email Deliverability",
    description=(
        "Verify a single B2B company domain, URL, or work email via live DNS (MX/SPF/DMARC/TXT) "
        "and public webpage inspection, returning email deliverability score (0-100), copy-paste "
        "DNS fix records, 35+ web/DNS SaaS technologies, public emails, and social profiles. "
        "Use for B2B sales enrichment, lead qualification, or email hygiene checks; do NOT use "
        "for AI-crawler robots.txt, llms.txt generation, or Schema.org SEO audits (use "
        "audit_geo_ai_readiness instead). No API key required; performs read-only DNS and HTTPS "
        "queries against public domains only (blocks private/loopback/metadata IPs with an error; "
        "never sends test emails or probes private mailboxes). Unreachable or NXDOMAIN public "
        "domains return status='error' with structured errorCode."
    ),
    annotations=ToolAnnotations(
        title="Audit B2B Domain Contacts, Tech Stack & Email Deliverability",
        read_only_hint=True,
        destructive_hint=False,
        idempotent_hint=True,
        open_world_hint=True,
    ),
    structured_output=True,
)
async def audit_b2b_domain(
    target: Annotated[
        str,
        Field(
            description=(
                "Public company domain, website URL, or business email to audit "
                "(e.g., 'stripe.com', 'https://linear.app', or 'sales@apify.com')."
            ),
            min_length=1,
            max_length=255,
        ),
    ],
    max_contact_pages: Annotated[
        int,
        Field(
            default=2,
            ge=0,
            le=4,
            description=(
                "Maximum internal contact/about subpages to inspect beyond the homepage "
                "(0 checks homepage only; default 2)."
            ),
        ),
    ] = 2,
    check_ai_readiness: Annotated[
        bool,
        Field(
            default=True,
            description="Whether to also check if a non-HTML /llms.txt file exists on the domain.",
        ),
    ] = True,
    timeout_secs: Annotated[
        float,
        Field(
            default=10.0,
            ge=3.0,
            le=25.0,
            description="Per-request HTTP timeout in seconds (3 to 25; default 10).",
        ),
    ] = 10.0,
) -> DomainAuditResult:
    await _validate_public_target(target)

    resolver = dns.asyncresolver.Resolver()
    resolver.lifetime = min(6.0, timeout_secs)
    resolver.timeout = min(4.0, timeout_secs)

    async with _make_public_http_client(timeout_secs) as client:
        raw = await domain_auditor.audit_single_target(
            target,
            client=client,
            resolver=resolver,
            max_contact_pages=max_contact_pages,
            check_ai_readiness=check_ai_readiness,
            timeout_secs=timeout_secs,
        )

    dns_fixes = _build_dns_fix_recommendations(
        raw.get("domain") or "",
        has_mx=bool(raw.get("hasMx")),
        has_spf=bool(raw.get("hasSpf")),
        spf_strictness=str(raw.get("spfStrictness") or "missing"),
        has_dmarc=bool(raw.get("hasDmarc")),
        dmarc_policy=str(raw.get("dmarcPolicy") or "missing"),
        email_provider=str(raw.get("emailProvider") or "None"),
    )

    return DomainAuditResult(
        inputTarget=raw["inputTarget"],
        domain=raw["domain"],
        status=raw["status"],
        companyName=raw.get("companyName"),
        websiteUrl=raw.get("websiteUrl"),
        httpStatus=raw.get("httpStatus"),
        emails=raw.get("emails") or [],
        phones=raw.get("phones") or [],
        socialLinks=raw.get("socialLinks") or {},
        techStack=raw.get("techStack") or [],
        dnsVerifiedSaas=raw.get("dnsVerifiedSaas") or [],
        emailProvider=raw.get("emailProvider") or "None",
        hasMx=bool(raw.get("hasMx")),
        mxRecords=raw.get("mxRecords") or [],
        hasSpf=bool(raw.get("hasSpf")),
        spfStrictness=raw.get("spfStrictness") or "missing",
        hasDmarc=bool(raw.get("hasDmarc")),
        dmarcPolicy=raw.get("dmarcPolicy") or "missing",
        isDisposableDomain=bool(raw.get("isDisposableDomain")),
        deliverabilityScore=int(raw.get("deliverabilityScore") or 0),
        deliverabilityTier=raw.get("deliverabilityTier") or "undeliverable",
        dnsFixRecommendations=dns_fixes,
        hasLlmsTxt=raw.get("hasLlmsTxt"),
        inputEmailSyntaxValid=raw.get("inputEmailSyntaxValid"),
        inputEmailRoleBased=raw.get("inputEmailRoleBased"),
        pagesInspected=int(raw.get("pagesInspected") or 0),
        errorCode=raw.get("errorCode"),
        errorMessage=raw.get("errorMessage"),
        auditedAt=raw["auditedAt"],
    )


# ---------------------------------------------------------------------------
# Tool 2: audit_geo_ai_readiness
# ---------------------------------------------------------------------------
@mcp.tool(
    name="audit_geo_ai_readiness",
    title="Audit Website GEO AI-Search Readiness & Generate Fix Pack",
    description=(
        "Audit a public website's Generative Engine Optimization (GEO) and AI-search readiness "
        "(0-100 score, grade A+ to F) by live-testing 6 AI crawler HTTP requests (GPTBot, "
        "OAI-SearchBot, ClaudeBot, PerplexityBot, Google-Extended, Googlebot) against Chrome "
        "baseline to catch silent Cloudflare/WAF blocks, plus robots.txt, /llms.txt, sitemap.xml, "
        "Schema.org required-field validation, multi-page AEO citability, and SPA/CSR risk; "
        "optionally synthesizes deployable /llms.txt, robots.txt, JSON-LD, and Cloudflare WAF "
        "fix files. Use when evaluating AI-search visibility or generating GEO remediation files; "
        "do NOT use for DNS MX/SPF/DMARC email checks or B2B contact lookup (use audit_b2b_domain "
        "instead). No API key required; performs read-only static HTTPS fetches without executing "
        "JavaScript and blocks private/loopback/metadata IPs. WAF-blocked (403/429) or dead URLs "
        "return status='error' with explicit errorCode."
    ),
    annotations=ToolAnnotations(
        title="Audit Website GEO AI-Search Readiness & Generate Fix Pack",
        read_only_hint=True,
        destructive_hint=False,
        idempotent_hint=True,
        open_world_hint=True,
    ),
    structured_output=True,
)
async def audit_geo_ai_readiness(
    url: Annotated[
        str,
        Field(
            description=(
                "Public website URL or domain to audit for AI-search readiness "
                "(e.g., 'https://python.org' or 'stripe.com')."
            ),
            min_length=1,
            max_length=500,
        ),
    ],
    generate_fix_pack: Annotated[
        bool,
        Field(
            default=True,
            description=(
                "When true (default), crawls key public subpages and synthesizes ready-to-deploy "
                "generatedLlmsTxt, generatedRobotsTxtPatch, generatedJsonLd, generatedWafPatch, "
                "and executiveAuditMarkdown."
            ),
        ),
    ] = True,
    max_discovery_pages: Annotated[
        int,
        Field(
            default=3,
            ge=0,
            le=6,
            description=(
                "Maximum internal key subpages (/docs, /pricing, /about, /blog, /faq) to probe "
                "for multi-page AEO citability and /llms.txt generation (0 to 6; default 3)."
            ),
        ),
    ] = 3,
    check_sitemap: Annotated[
        bool,
        Field(
            default=True,
            description="Whether to fetch and count <loc> entries in sitemap.xml.",
        ),
    ] = True,
    timeout_secs: Annotated[
        float,
        Field(
            default=12.0,
            ge=4.0,
            le=25.0,
            description="Per-request HTTP timeout in seconds (4 to 25; default 12).",
        ),
    ] = 12.0,
) -> GeoAuditResult:
    await _validate_public_target(url)

    async with _make_public_http_client(timeout_secs) as client:
        raw = await geo_auditor.audit_geo_url(
            url,
            client=client,
            generate_fix_pack=generate_fix_pack,
            max_discovery_pages=max_discovery_pages,
            test_live_ai_bots=True,
            check_broken_links=False,
            check_sitemap=check_sitemap,
            check_llms_full=True,
            timeout_secs=timeout_secs,
        )

    discovered_pages = raw.get("discoveredKeyPages") or []
    score_breakdown = {
        "aiCrawler": int(raw.get("aiCrawlerAccessScore") or 0),
        "llmsTxt": int(raw.get("llmsTxtScore") or 0),
        "structuredData": int(raw.get("structuredDataScore") or 0),
        "citationContent": int(raw.get("citationContentScore") or 0),
    }

    return GeoAuditResult(
        inputUrl=raw["inputUrl"],
        finalUrl=raw.get("finalUrl"),
        domain=raw["domain"],
        status=raw["status"],
        geoScore=int(raw.get("geoReadinessScore") or 0),
        geoGrade=raw.get("grade") or "F",
        scoreBreakdown=score_breakdown,
        hasRobotsTxt=bool(raw.get("hasRobotsTxt")),
        aiCrawlers=raw.get("aiCrawlers") or {},
        blockedAiCrawlers=raw.get("blockedAiCrawlers") or [],
        liveAiBotMatrix=raw.get("liveAiBotMatrix") or {},
        liveAiBotSummary=raw.get("liveAiBotSummary") or {},
        siteAvgAeoCitability=float(raw.get("siteAvgAeoCitability") or 0.0),
        hasLlmsTxt=bool(raw.get("hasLlmsTxt")),
        llmsTxtValidFormat=bool(raw.get("llmsTxtValid")),
        llmsTxtLinkCount=int(raw.get("llmsTxtLinkCount") or 0),
        hasLlmsFullTxt=bool(raw.get("hasLlmsFullTxt")),
        hasSitemap=bool(raw.get("hasSitemap")),
        sitemapEntryCount=int(raw.get("sitemapEntryCount") or 0),
        jsonLdTypes=raw.get("schemaTypes") or [],
        schemaValidationIssues=raw.get("schemaValidationIssues") or [],
        wordCount=int(raw.get("wordCount") or 0),
        csrRiskLevel=raw.get("csrRiskLevel") or "unknown",
        textToHtmlRatio=float(raw.get("textToHtmlRatio") or 0.0),
        discoveredSubpagesCount=len(discovered_pages),
        discoveredSubpages=discovered_pages,
        recommendations=raw.get("recommendations") or [],
        generatedLlmsTxt=raw.get("generatedLlmsTxt"),
        generatedRobotsTxtPatch=raw.get("generatedRobotsTxtPatch"),
        generatedJsonLd=raw.get("generatedJsonLd"),
        generatedWafPatch=raw.get("generatedWafPatch"),
        executiveAuditMarkdown=raw.get("executiveAuditMarkdown"),
        errorCode=raw.get("errorCode"),
        auditedAt=raw["auditedAt"],
    )


# ---------------------------------------------------------------------------
# Tool 3: fetch_ats_buying_intent_jobs
# ---------------------------------------------------------------------------
@mcp.tool(
    name="fetch_ats_buying_intent_jobs",
    title="Fetch ATS Job Board Listings & Tech Buying-Intent Signals",
    description=(
        "Fetch live public job postings from a company's Greenhouse, Lever, or Ashby ATS board, "
        "normalizing salary ranges, department, seniority, remote status, and 40+ B2B tech-stack "
        "buying-intent signals (e.g., Snowflake, Kubernetes, Salesforce, PyTorch). Use when "
        "tracking a target account's hiring velocity or technology adoption; do NOT use for "
        "company DNS/website verification (use audit_b2b_domain) or SEC fundraising disclosures "
        "(use search_sec_form_d_filings). No API key required; queries only official public ATS "
        "JSON APIs (boards-api.greenhouse.io, api.ashbyhq.com, api.lever.co). Passing a bare "
        "company slug probes all three providers automatically; unknown boards return "
        "status='board_not_found' without raising."
    ),
    annotations=ToolAnnotations(
        title="Fetch ATS Job Board Listings & Tech Buying-Intent Signals",
        read_only_hint=True,
        destructive_hint=False,
        idempotent_hint=True,
        open_world_hint=True,
    ),
    structured_output=True,
)
async def fetch_ats_buying_intent_jobs(
    board: Annotated[
        str,
        Field(
            description=(
                "ATS board identifier as 'provider:slug', full board URL, or bare company slug "
                "(e.g., 'greenhouse:anthropic', 'ashby:linear', 'lever:zoox', or 'stripe')."
            ),
            min_length=1,
            max_length=200,
        ),
    ],
    max_jobs: Annotated[
        int,
        Field(
            default=15,
            ge=1,
            le=50,
            description="Maximum matched job postings to return (1 to 50; default 15).",
        ),
    ] = 15,
    keyword_filter: Annotated[
        list[str] | None,
        Field(
            default=None,
            description=(
                "Optional list of case-insensitive keywords; a job matches if any keyword "
                "appears in its title, department, or description (e.g., ['AI', 'Sales'])."
            ),
        ),
    ] = None,
    remote_only: Annotated[
        bool,
        Field(
            default=False,
            description="If true, return only roles marked as remote.",
        ),
    ] = False,
    only_with_salary: Annotated[
        bool,
        Field(
            default=False,
            description="If true, return only roles with a disclosed compensation range.",
        ),
    ] = False,
    posted_within_days: Annotated[
        int,
        Field(
            default=0,
            ge=0,
            le=365,
            description="Filter to postings updated within the last N days (0 disables age filtering).",
        ),
    ] = 0,
) -> AtsBoardResult:
    cleaned_board = (board or "").strip()
    if not cleaned_board:
        raise ToolError("Parameter 'board' cannot be empty (example: 'greenhouse:anthropic').")

    spec = ats_engine.parse_board_spec(cleaned_board)
    if spec.invalid_reason:
        raise ToolError(f"Invalid ATS board specification '{cleaned_board}': {spec.invalid_reason}")

    async with httpx.AsyncClient(
        headers={"User-Agent": DEFAULT_HTTP_UA, "Accept": "application/json"},
        timeout=httpx.Timeout(18.0, connect=8.0),
        follow_redirects=True,
    ) as client:
        rows = await ats_engine.fetch_and_filter_board(
            cleaned_board,
            client=client,
            max_jobs_per_board=max_jobs,
            keyword_filter=keyword_filter,
            remote_only=remote_only,
            only_with_salary=only_with_salary,
            posted_within_days=posted_within_days,
            include_full_description=False,
            timeout_secs=18.0,
        )

    if len(rows) == 1 and rows[0].get("status") in ("board_not_found", "board_error"):
        err_row = rows[0]
        return AtsBoardResult(
            status=str(err_row["status"]),
            atsProvider=str(err_row.get("atsProvider") or "unknown"),
            boardSlug=str(err_row.get("boardSlug") or spec.slug),
            companyName=str(err_row.get("companyName") or ats_engine.format_company_from_slug(spec.slug)),
            matchedJobCount=0,
            topTechSignals={},
            jobs=[],
            errorMessage=err_row.get("errorMessage"),
            extractedAt=str(err_row["extractedAt"]),
        )

    # Normal matched rows (may be empty if filters matched 0 jobs)
    provider = str(rows[0].get("atsProvider")) if rows else (spec.provider or "auto")
    slug = str(rows[0].get("boardSlug")) if rows else spec.slug
    company = str(rows[0].get("companyName")) if rows else ats_engine.format_company_from_slug(spec.slug)
    extracted_at = str(rows[0].get("extractedAt")) if rows else geo_auditor.utc_now_iso()

    signal_counts: Counter[str] = Counter()
    items: list[AtsJobItem] = []
    for row in rows:
        sigs = row.get("techSignals") or []
        signal_counts.update(sigs)
        items.append(
            AtsJobItem(
                jobId=row.get("jobId"),
                title=row.get("title"),
                department=row.get("department"),
                departmentCategory=row.get("departmentCategory"),
                seniorityLevel=row.get("seniorityLevel"),
                location=row.get("location"),
                workplaceType=row.get("workplaceType"),
                isRemote=bool(row.get("isRemote")),
                salaryMin=row.get("salaryMin"),
                salaryMax=row.get("salaryMax"),
                salaryCurrency=row.get("salaryCurrency"),
                salaryInterval=row.get("salaryInterval"),
                techSignals=sigs,
                publishedAt=row.get("publishedAt"),
                jobUrl=row.get("jobUrl"),
                descriptionSnippet=row.get("descriptionSnippet"),
            )
        )

    return AtsBoardResult(
        status="ok",
        atsProvider=provider,
        boardSlug=slug,
        companyName=company,
        matchedJobCount=len(items),
        topTechSignals=dict(signal_counts.most_common(15)),
        jobs=items,
        errorMessage=None,
        extractedAt=extracted_at,
    )


# ---------------------------------------------------------------------------
# Tool 4: inspect_shopify_catalog_diff
# ---------------------------------------------------------------------------
@mcp.tool(
    name="inspect_shopify_catalog_diff",
    title="Inspect Shopify Store Catalog & Diff Price/Stock Changes",
    description=(
        "Inspect a public Shopify storefront's product catalog, variant prices, discount "
        "percentages, and inventory availability via /products.json and /meta.json, and "
        "optionally diff against a previous_snapshot to detect price_drop, price_increase, "
        "restocked, out_of_stock, new, and removed products. Use for e-commerce competitor "
        "pricing and stock monitoring on Shopify stores; do NOT use for non-Shopify websites "
        "or SEO/GEO audits (use audit_geo_ai_readiness instead). Pass previous_snapshot from a "
        "prior call's nextSnapshot field; only_changes filters results only when "
        "previous_snapshot is provided. No API key required; read-only public HTTPS requests "
        "with SSRF protection; non-Shopify or blocked stores return status='error'."
    ),
    annotations=ToolAnnotations(
        title="Inspect Shopify Store Catalog & Diff Price/Stock Changes",
        read_only_hint=True,
        destructive_hint=False,
        idempotent_hint=True,
        open_world_hint=True,
    ),
    structured_output=True,
)
async def inspect_shopify_catalog_diff(
    store_url: Annotated[
        str,
        Field(
            description="Public Shopify storefront domain or URL (e.g., 'allbirds.com' or 'https://gymshark.com').",
            min_length=1,
            max_length=255,
        ),
    ],
    max_products: Annotated[
        int,
        Field(
            default=25,
            ge=1,
            le=100,
            description="Maximum matching products to return (1 to 100; default 25).",
        ),
    ] = 25,
    collection_handle: Annotated[
        str,
        Field(
            default="",
            max_length=120,
            description="Optional Shopify collection slug to scope the scan (e.g., 'mens-runners'). Empty scans the full catalog.",
        ),
    ] = "",
    in_stock_only: Annotated[
        bool,
        Field(
            default=False,
            description="If true, return only products with at least one in-stock variant.",
        ),
    ] = False,
    min_price: Annotated[
        float | None,
        Field(
            default=None,
            ge=0.0,
            description="Optional minimum variant price filter in the store's currency.",
        ),
    ] = None,
    max_price: Annotated[
        float | None,
        Field(
            default=None,
            ge=0.0,
            description="Optional maximum variant price filter in the store's currency.",
        ),
    ] = None,
    keyword_filter: Annotated[
        str,
        Field(
            default="",
            max_length=100,
            description="Optional case-insensitive substring matched against title, vendor, type, and tags.",
        ),
    ] = "",
    previous_snapshot: Annotated[
        list[dict[str, Any]] | None,
        Field(
            default=None,
            description=(
                "Optional list of baseline entries from an earlier call's nextSnapshot "
                "(each with storeDomain, productId, minPrice, inStock) to compute price/stock diffs."
            ),
        ),
    ] = None,
    only_changes: Annotated[
        bool,
        Field(
            default=False,
            description="When true and previous_snapshot is supplied, omit unchanged products.",
        ),
    ] = False,
) -> ShopifyCatalogResult:
    if min_price is not None and max_price is not None and min_price > max_price:
        raise ToolError(f"min_price ({min_price}) cannot be greater than max_price ({max_price}).")

    await _validate_public_target(store_url)
    prev_map = shopify_engine.index_previous_snapshot(previous_snapshot or [])

    async with _make_public_http_client(15.0) as client:
        emitted, snapshot_entries, err_rec = await shopify_engine.fetch_store_products(
            store_url,
            client=client,
            collection_handle=collection_handle,
            max_products=max_products,
            in_stock_only=in_stock_only,
            min_price=min_price,
            max_price=max_price,
            keyword_filter=keyword_filter.strip().lower(),
            vendor_filter="",
            product_type_filter="",
            include_variants=False,
            prev_map=prev_map,
            only_changes=only_changes,
            timeout_secs=15.0,
        )

    if err_rec is not None:
        return ShopifyCatalogResult(
            status="error",
            storeDomain=str(err_rec.get("storeDomain") or store_url.strip()),
            currency=str(err_rec.get("currency") or "USD"),
            returnedCount=0,
            diffSummary={},
            products=[],
            nextSnapshot=[],
            errorCode=str(err_rec.get("errorCode") or "SHOPIFY_ENDPOINT_UNAVAILABLE"),
            scrapedAt=str(err_rec["scrapedAt"]),
        )

    diff_counts: Counter[str] = Counter()
    products: list[ShopifyProductItem] = []
    for rec in emitted:
        d_status = str(rec.get("diffStatus") or "snapshot")
        diff_counts[d_status] += 1
        products.append(
            ShopifyProductItem(
                productId=int(rec["productId"]),
                handle=str(rec.get("handle") or ""),
                title=str(rec.get("title") or ""),
                vendor=str(rec.get("vendor") or ""),
                productType=str(rec.get("productType") or ""),
                productUrl=str(rec.get("productUrl") or ""),
                currency=str(rec.get("currency") or "USD"),
                minPrice=float(rec.get("minPrice") or 0.0),
                maxPrice=float(rec.get("maxPrice") or 0.0),
                compareAtPrice=rec.get("compareAtPrice"),
                discountPct=float(rec.get("discountPct") or 0.0),
                inStock=bool(rec.get("inStock")),
                availableVariantCount=int(rec.get("availableVariantCount") or 0),
                variantCount=int(rec.get("variantCount") or 0),
                diffStatus=d_status,
                previousPrice=rec.get("previousPrice"),
                priceDelta=rec.get("priceDelta"),
                priceDeltaPct=rec.get("priceDeltaPct"),
                tags=rec.get("tags") or [],
            )
        )

    _, domain = shopify_engine.normalize_store_url(store_url)
    currency = products[0].currency if products else "USD"
    scraped_at = str(emitted[0]["scrapedAt"]) if emitted else shopify_engine.utc_now_iso()

    return ShopifyCatalogResult(
        status="ok",
        storeDomain=domain,
        currency=currency,
        returnedCount=len(products),
        diffSummary=dict(diff_counts),
        products=products,
        nextSnapshot=snapshot_entries[:200],
        errorCode=None,
        scrapedAt=scraped_at,
    )


# ---------------------------------------------------------------------------
# Tool 5: search_sec_form_d_filings
# ---------------------------------------------------------------------------
@mcp.tool(
    name="search_sec_form_d_filings",
    title="Search US SEC Form D Startup Funding Filings",
    description=(
        "Query live US SEC EDGAR Form D private-placement XML filings to discover freshly funded "
        "operating startups with offering size, capital raised USD, inferred roundStage, "
        "executive roster, state, phone, and deterministic B2B lead score (0-100), automatically "
        "filtering out pooled investment/hedge/PE funds and passive real-estate/SPV shells by "
        "default. Use when prospecting newly funded US private companies; do NOT use for "
        "public-company 10-K/10-Q filings or job board hiring signals (use "
        "fetch_ats_buying_intent_jobs instead). No API key required; queries official SEC EDGAR "
        "endpoints (efts.sec.gov, www.sec.gov) with a compliant User-Agent and built-in <=4.5 "
        "req/s rate limiting. Interactive cap is 25 qualified filings per call."
    ),
    annotations=ToolAnnotations(
        title="Search US SEC Form D Startup Funding Filings",
        read_only_hint=True,
        destructive_hint=False,
        idempotent_hint=True,
        open_world_hint=True,
    ),
    structured_output=True,
)
async def search_sec_form_d_filings(
    days_back: Annotated[
        int,
        Field(
            default=7,
            ge=1,
            le=90,
            description="Number of recent calendar days to search when explicit start_date/end_date are omitted (1 to 90; default 7).",
        ),
    ] = 7,
    max_results: Annotated[
        int,
        Field(
            default=10,
            ge=1,
            le=25,
            description="Maximum qualified Form D filings to return (1 to 25; default 10).",
        ),
    ] = 10,
    exclude_pooled_funds: Annotated[
        bool,
        Field(
            default=True,
            description="When true (default), automatically exclude hedge funds, PE/VC funds, and REITs.",
        ),
    ] = True,
    exclude_spv_and_real_estate: Annotated[
        bool,
        Field(
            default=True,
            description="When true (default), also exclude real-estate syndication LPs, oil/gas partnerships, and acquisition SPV/holding shells.",
        ),
    ] = True,
    include_amendments: Annotated[
        bool,
        Field(
            default=False,
            description="When false (default), query new Form D notices only; when true, also include Form D/A amendments.",
        ),
    ] = False,
    industry_filter: Annotated[
        str,
        Field(
            default="",
            max_length=80,
            description="Optional case-insensitive industry substring filter (e.g., 'Technology', 'Biotechnology', 'Health Care').",
        ),
    ] = "",
    state_filter: Annotated[
        str,
        Field(
            default="",
            max_length=10,
            description="Optional 2-letter US state code filter (e.g., 'CA', 'NY', 'TX', 'DE').",
        ),
    ] = "",
    min_raised_usd: Annotated[
        float,
        Field(
            default=0.0,
            ge=0.0,
            description="Minimum capital already sold/raised in USD (0 disables minimum filter).",
        ),
    ] = 0.0,
    keyword: Annotated[
        str,
        Field(
            default="",
            max_length=100,
            description="Optional SEC EDGAR full-text keyword filter (e.g., 'AI', 'Robotics', 'Therapeutics').",
        ),
    ] = "",
) -> SecFormDSearchResult:
    start_date, end_date = formd_engine.resolve_date_range(
        days_back=days_back,
        start_date="",
        end_date="",
    )
    forms = "D,D/A" if include_amendments else "D"
    limiter = formd_engine.RateLimiter(rate_per_sec=4.5)
    queried_at = formd_engine.utc_now_iso()

    industry_terms = [industry_filter.strip().lower()] if industry_filter.strip() else []
    state_terms = [state_filter.strip().upper()] if state_filter.strip() else []
    min_sold = min_raised_usd if min_raised_usd > 0 else None

    qualified: list[FormDFilingItem] = []
    inspected = 0
    excluded_funds = 0
    total_hits = 0

    try:
        async with httpx.AsyncClient(
            headers={"User-Agent": DEFAULT_SEC_UA, "Accept": "application/json,application/xml,*/*"},
            timeout=httpx.Timeout(18.0, connect=8.0),
            follow_redirects=True,
        ) as client:
            # Scan up to 50 raw hits to satisfy 2-layer filters while staying fast and respectful to SEC EDGAR.
            raw_scan_budget = min(50, max(20, max_results * 5))
            hits, total_hits = await formd_engine.search_efts_hits(
                client,
                limiter,
                start_date=start_date,
                end_date=end_date,
                forms=forms,
                keyword=keyword.strip(),
                offset=0,
                size=raw_scan_budget,
                timeout_secs=18.0,
            )

            for hit in hits:
                if len(qualified) >= max_results:
                    break
                parsed = await formd_engine.fetch_and_parse_hit(
                    hit,
                    client=client,
                    limiter=limiter,
                    timeout_secs=15.0,
                )
                if not parsed:
                    continue
                inspected += 1

                if (exclude_pooled_funds and parsed.get("isPooledInvestmentFund")) or (
                    exclude_spv_and_real_estate and parsed.get("isPassiveVehicle")
                ):
                    excluded_funds += 1
                    continue

                if not formd_engine.matches_lead_filters(
                    parsed,
                    exclude_pooled_funds=exclude_pooled_funds,
                    exclude_spv_and_real_estate=exclude_spv_and_real_estate,
                    industry_groups=industry_terms,
                    states=state_terms,
                    min_offering_usd=None,
                    min_sold_usd=min_sold,
                ):
                    continue

                raw_execs = parsed.get("executives") or []
                formatted_execs: list[str] = []
                for ex in raw_execs:
                    if isinstance(ex, dict) and ex.get("name"):
                        roles = ", ".join(ex.get("roles") or [])
                        formatted_execs.append(f"{ex['name']} ({roles})" if roles else str(ex["name"]))
                    elif isinstance(ex, str):
                        formatted_execs.append(ex)

                qualified.append(
                    FormDFilingItem(
                        accessionNumber=str(parsed["accessionNumber"]),
                        cik=str(parsed["cik"]),
                        formType=str(parsed.get("filingType") or "D"),
                        fileDate=str(parsed["fileDate"]),
                        companyName=str(parsed.get("entityName") or ""),
                        entityType=str(parsed.get("entityType") or ""),
                        industryGroup=str(parsed.get("industryGroup") or ""),
                        entityClassification=str(parsed.get("entityClassification") or "operating_company"),
                        roundStage=str(parsed.get("roundStage") or "Undisclosed / Indefinite"),
                        isPooledInvestmentFund=bool(parsed.get("isPooledInvestmentFund")),
                        state=str(parsed.get("state") or ""),
                        city=str(parsed.get("city") or ""),
                        phone=str(parsed.get("phone") or ""),
                        totalOfferingAmountUsd=parsed.get("totalOfferingAmountUsd"),
                        totalAmountSoldUsd=parsed.get("totalAmountSoldUsd"),
                        totalInvestors=parsed.get("totalInvestors"),
                        relatedPersons=formatted_execs,
                        leadScore=int(parsed.get("leadScore") or 0),
                        filingUrl=str(parsed["filingUrl"]),
                    )
                )
    except httpx.HTTPError as exc:
        return SecFormDSearchResult(
            status="error",
            dateRange=f"{start_date}..{end_date}",
            totalEftsHits=total_hits,
            inspectedFilings=inspected,
            excludedPooledFundsCount=excluded_funds,
            returnedCount=len(qualified),
            filings=qualified,
            errorMessage=f"SEC EDGAR request error: {type(exc).__name__}: {str(exc)[:180]}",
            queriedAt=queried_at,
        )

    qualified.sort(key=lambda item: (item.leadScore, item.totalAmountSoldUsd or 0.0), reverse=True)

    return SecFormDSearchResult(
        status="ok",
        dateRange=f"{start_date}..{end_date}",
        totalEftsHits=total_hits,
        inspectedFilings=inspected,
        excludedPooledFundsCount=excluded_funds,
        returnedCount=len(qualified),
        filings=qualified,
        errorMessage=None,
        queriedAt=queried_at,
    )


# ---------------------------------------------------------------------------
# MCP Resources (Read-only documentation & scoring rubrics)
# ---------------------------------------------------------------------------
@mcp.resource(
    "b2b://scoring/rubrics",
    name="scoring_rubrics",
    title="Deterministic Scoring Rubrics (GEO, Email Deliverability & Form D Lead Score)",
    description=(
        "Exact point-by-point deterministic formulas used by audit_geo_ai_readiness, "
        "audit_b2b_domain, and search_sec_form_d_filings so agents can explain scores accurately."
    ),
    mime_type="text/markdown",
)
def get_scoring_rubrics() -> str:
    return """# Deterministic Scoring Rubrics (b2b-data-mcp v2.0)

## 1. GEO AI-Search Readiness Score (`audit_geo_ai_readiness`, 0–100 across 4 × 25-pt Pillars)
- **AI Crawler Access (`aiCrawler`) — 25 pts**: `/robots.txt` presence (+5), RFC 9309 allow status for core AI search bots (`GPTBot`, `OAI-SearchBot`, `ChatGPT-User`, `ClaudeBot`, `Claude-SearchBot`, `PerplexityBot`, +15), and absence of `noindex`/`noai` directives (+5).
- **`/llms.txt` & `/llms-full.txt` (`llmsTxt`) — 25 pts**: Non-HTML `/llms.txt` presence (+12), llmstxt.org Markdown H1 + link validity (+8), and `/llms-full.txt` (+5).
- **Structured Data & Discovery (`structuredData`) — 25 pts**: Valid Schema.org JSON-LD `@type` entities (+8 to +13), reachable XML `sitemap.xml` (+5), self-referencing canonical (+3), and title/meta/OpenGraph completeness (+4).
- **Citation Content & Static HTML (`citationContent`) — 25 pts**: Server-rendered word depth and low CSR/JS-shell risk, semantic heading structure (H1/H2), scannable lists/tables, HTTPS/HSTS, and freshness timestamps.
- **Grades**: `A+` (90–100), `A` (80–89), `B` (70–79), `C` (60–69), `D` (40–59), `F` (<40).

## 2. Email Deliverability Score (`audit_b2b_domain`, 0–100)
- **Valid MX + Non-Disposable Baseline**: +45 pts (0 if disposable or missing MX, or 10 if public IP without MX; always `undeliverable`).
- **SPF Record & Strictness**: Hardfail `-all` or softfail `~all` (+18), neutral/permissive (+10).
- **DMARC Policy**: `p=reject` (+25), `p=quarantine` (+20), `p=none` (+10).
- **Web & HTTPS Trust**: Public A/AAAA web record (+5) + valid HTTPS (+7).
- **Tiers**: `high` (≥80), `medium` (55–79), `low` (<55), `undeliverable` (no MX or disposable).

## 3. SEC Form D B2B Startup Lead Score (`search_sec_form_d_filings`, 0–100)
- **Operating-Company Signal**: High-signal operating industry (`Technology`, `Biotechnology`, `Health Care`, `Commercial`, etc.), non-pooled-fund status.
- **Capital Velocity**: Verified `totalAmountSoldUsd` and offering size tiers (`$500K+`, `$2M+`, `$10M+`).
- **Outreach Completeness**: Verified executive/founder roster (`relatedPersons`), US state/city, and public phone number.
"""


@mcp.resource(
    "b2b://reference/scale-guide",
    name="scale_guide",
    title="Local Interactive Mode vs Bulk Cloud Automation Reference",
    description=(
        "Reference explaining local single-target interactive limits and optional high-volume "
        "batch execution options (companion Apify Actors and included n8n workflows)."
    ),
    mime_type="text/markdown",
)
def get_scale_guide() -> str:
    return """# Local Interactive Mode vs Bulk Cloud Scale

## Local Standalone MCP Server (Included in This Repository)
- **Auth required**: None (`$0.00`, zero API keys, runs locally over `stdio` or `streamable-http`).
- **Best for**: Interactive agent workflows in Claude Desktop, Cursor, VS Code, Windsurf, or Glama Hosted MCP (1 target per tool call; up to 25 SEC filings, 50 ATS jobs, or 100 Shopify SKUs per call).

## Optional Bulk & Scheduled Pipelines (1,000+ Targets)
When you need scheduled daily/weekly pipelines across hundreds or thousands of domains, stores, or filings:
- **n8n Templates**: Import ready-to-run workflows from `n8n-templates/` in this repository (including the 48-node `flagship-01-b2b-funding-signals-deal-flow-analyst.json`).
- **Companion Cloud Actors (Apify Pay-Per-Event)**:
  - Domain Auditor: `https://apify.com/lafa800/b2b-domain-contact-tech-verifier`
  - GEO AI-Search Auditor: `https://apify.com/lafa800/geo-ai-search-readiness-auditor`
  - ATS Buying-Intent Jobs: `https://apify.com/lafa800/b2b-ats-buying-intent-jobs`
  - Shopify Price Diff Monitor: `https://apify.com/lafa800/shopify-catalog-price-diff-monitor`
  - US Form D Funding Leads: `https://apify.com/lafa800/us-form-d-funding-leads`
"""


# ---------------------------------------------------------------------------
# MCP Prompts (Reusable multi-tool workflows)
# ---------------------------------------------------------------------------
@mcp.prompt(
    name="prospect_account_brief",
    title="B2B Account Research & Buying-Intent Brief",
    description=(
        "Orchestrate audit_b2b_domain, audit_geo_ai_readiness, and optional "
        "fetch_ats_buying_intent_jobs to produce a factual B2B prospect account brief."
    ),
)
def prospect_account_brief(
    domain: Annotated[str, Field(description="Target company domain (e.g., 'linear.app').")],
    ats_board: Annotated[
        str,
        Field(
            default="",
            description="Optional ATS board slug or 'provider:slug' (e.g., 'ashby:linear').",
        ),
    ] = "",
) -> str:
    ats_step = (
        f"3. Call `fetch_ats_buying_intent_jobs` with `board='{ats_board}'` to extract active roles and tech buying signals.\n"
        if ats_board.strip()
        else f"3. Optionally call `fetch_ats_buying_intent_jobs` with the company slug derived from `{domain}` to check active hiring.\n"
    )
    return (
        f"Build a concise, strictly evidence-backed B2B Account Brief for `{domain}`:\n"
        f"1. Call `audit_b2b_domain(target='{domain}')` to inspect email deliverability, SPF/DMARC fixes, contacts, and SaaS tech stack.\n"
        f"2. Call `audit_geo_ai_readiness(url='https://{domain}', generate_fix_pack=False)` to check AI-search visibility and crawler policies.\n"
        f"{ats_step}"
        "4. Present a structured Markdown brief with: Company Snapshot, Tech Stack & Hiring Intent, "
        "Email/GEO Quick Wins (concrete gaps only), and Suggested Outreach Angle. Cite only tool-returned facts."
    )


@mcp.prompt(
    name="geo_fix_plan",
    title="Generate Deployable GEO & AI-Search Remediation Plan",
    description=(
        "Run audit_geo_ai_readiness with generate_fix_pack=True and turn the output into "
        "a step-by-step developer PR checklist with ready-to-paste files."
    ),
)
def geo_fix_plan(
    url: Annotated[str, Field(description="Public website URL to audit and remediate (e.g., 'https://python.org').")],
) -> str:
    return (
        f"Audit `{url}` for AI-search visibility and produce an implementation-ready fix plan:\n"
        f"1. Call `audit_geo_ai_readiness(url='{url}', generate_fix_pack=True, max_discovery_pages=4)`.\n"
        "2. Report the exact `geoScore`, `geoGrade`, `scoreBreakdown`, `csrRiskLevel`, and any blocked AI crawlers.\n"
        "3. Present the exact `generatedLlmsTxt`, `generatedRobotsTxtPatch`, and `generatedJsonLd` code blocks "
        "with file paths where the developer should commit them, plus a prioritized remediation checklist."
    )


@mcp.prompt(
    name="weekly_funding_pipeline",
    title="Weekly US Startup Form D Funding Triage",
    description=(
        "Query recent non-fund US SEC Form D startup filings and rank top operating startups "
        "for B2B outreach."
    ),
)
def weekly_funding_pipeline(
    days_back: Annotated[str, Field(default="7", description="Lookback window in days (1–90).")] = "7",
    min_raised_usd: Annotated[str, Field(default="500000", description="Minimum capital raised in USD.")] = "500000",
) -> str:
    return (
        f"Build a fresh US startup funding pipeline for the past {days_back} days:\n"
        f"1. Call `search_sec_form_d_filings(days_back={days_back}, max_results=15, exclude_pooled_funds=True, min_raised_usd={min_raised_usd})`.\n"
        "2. Rank the returned operating startups by `leadScore` and `totalAmountSoldUsd` in a Markdown table showing: "
        "Company, Industry, State, Raised USD, Executives, Lead Score, and SEC Filing Link.\n"
        "3. Highlight the top 3 prospects and explain why they scored highest based strictly on the filing fields."
    )


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="b2b-data-mcp",
        description="B2B Sales, E-Commerce & GEO Intelligence MCP Server",
    )
    parser.add_argument(
        "--transport",
        choices=["stdio", "streamable-http", "sse"],
        default=os.environ.get("MCP_TRANSPORT", "stdio"),
        help="MCP transport mode (default: stdio; or env MCP_TRANSPORT).",
    )
    parser.add_argument(
        "--host",
        default=os.environ.get("MCP_HOST", "127.0.0.1"),
        help="Bind host for HTTP/SSE transports (default: 127.0.0.1; use 0.0.0.0 in Docker).",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=int(os.environ.get("MCP_PORT", "8000")),
        help="Bind port for HTTP/SSE transports (default: 8000).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> None:
    args = parse_args(argv)
    transport: Literal["stdio", "streamable-http", "sse"] = args.transport
    if transport == "stdio":
        mcp.run(transport="stdio")
    elif transport == "streamable-http":
        asyncio.run(
            mcp.run_streamable_http_async(
                host=args.host,
                port=args.port,
                streamable_http_path="/mcp",
                stateless_http=True,
            )
        )
    else:
        mcp.run(transport="sse")


if __name__ == "__main__":
    main()
