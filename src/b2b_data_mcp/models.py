"""Typed Pydantic v2 output schemas for MCP structuredContent and outputSchema."""

from __future__ import annotations

from typing import Any
from pydantic import BaseModel, Field


class DnsFixRecord(BaseModel):
    recordType: str = Field(description="DNS record type to add or update (e.g., TXT).")
    host: str = Field(description="DNS host/name where the record should be published (e.g., '@' or '_dmarc').")
    recommendedValue: str = Field(description="Ready-to-paste DNS TXT value to remediate the deliverability gap.")
    reason: str = Field(description="Concise explanation of the deliverability or spoofing risk addressed.")


class DomainAuditResult(BaseModel):
    inputTarget: str = Field(description="Original target string supplied by the caller.")
    domain: str = Field(description="Normalized root or target domain name.")
    status: str = Field(description="Audit outcome: 'ok', 'dns_only', or 'error'.")
    companyName: str | None = Field(default=None, description="Company or brand name detected from homepage metadata.")
    websiteUrl: str | None = Field(default=None, description="Final resolved website URL after redirects.")
    httpStatus: int | None = Field(default=None, description="HTTP status code of the homepage fetch.")
    emails: list[str] = Field(default_factory=list, description="Deduplicated public business emails found on inspected pages.")
    phones: list[str] = Field(default_factory=list, description="Public phone numbers extracted from inspected pages.")
    socialLinks: dict[str, str] = Field(default_factory=dict, description="Map of social platform names to discovered profile URLs.")
    techStack: list[str] = Field(default_factory=list, description="Detected web, analytics, CRM, and DNS-verified SaaS technologies.")
    dnsVerifiedSaas: list[str] = Field(default_factory=list, description="SaaS tools verified directly via DNS TXT verification records.")
    emailProvider: str = Field(description="Classified email host (e.g., Google Workspace, Microsoft 365, Custom / Self-Hosted, None).")
    hasMx: bool = Field(description="Whether at least one DNS MX record exists.")
    mxRecords: list[str] = Field(default_factory=list, description="Formatted DNS MX records ordered by priority.")
    hasSpf: bool = Field(description="Whether an SPF (v=spf1) TXT record was found.")
    spfStrictness: str = Field(description="SPF enforcement level: 'hardfail', 'softfail', 'neutral', 'permissive', or 'missing'.")
    hasDmarc: bool = Field(description="Whether a _dmarc TXT record was found.")
    dmarcPolicy: str = Field(description="DMARC policy: 'reject', 'quarantine', 'none', or 'missing'.")
    isDisposableDomain: bool = Field(description="Whether the domain matches a known disposable email provider.")
    deliverabilityScore: int = Field(description="Deterministic 0-100 email deliverability and domain hygiene score.")
    deliverabilityTier: str = Field(description="Deliverability tier: 'high' (>=80), 'medium' (55-79), 'low' (<55), or 'undeliverable'.")
    dnsFixRecommendations: list[DnsFixRecord] = Field(
        default_factory=list,
        description="Ready-to-paste DNS TXT remediation records when SPF or DMARC is missing or weak.",
    )
    hasLlmsTxt: bool | None = Field(default=None, description="Whether a non-HTML /llms.txt file was detected.")
    inputEmailSyntaxValid: bool | None = Field(default=None, description="If an email was passed, whether its RFC syntax is valid.")
    inputEmailRoleBased: bool | None = Field(default=None, description="If an email was passed, whether its local part is role-based (e.g., info@, sales@).")
    pagesInspected: int = Field(description="Number of live HTML pages fetched during the audit.")
    errorCode: str | None = Field(default=None, description="Machine-readable error code when status is 'error' or 'dns_only'.")
    errorMessage: str | None = Field(default=None, description="Human-readable diagnostic detail when an error or partial result occurred.")
    auditedAt: str = Field(description="UTC ISO-8601 timestamp of the audit.")


class GeoAuditResult(BaseModel):
    inputUrl: str = Field(description="Original URL supplied by the caller.")
    finalUrl: str | None = Field(default=None, description="Final resolved URL after HTTP redirects.")
    domain: str = Field(description="Normalized website domain.")
    status: str = Field(description="Audit status: 'ok' or 'error'.")
    geoScore: int = Field(description="Deterministic 0-100 Generative Engine Optimization (GEO) readiness score.")
    geoGrade: str = Field(description="Letter grade from A+ (90-100) down to F (<40).")
    scoreBreakdown: dict[str, int] = Field(default_factory=dict, description="Per-pillar deterministic point breakdown summing to geoScore.")
    hasRobotsTxt: bool = Field(description="Whether a valid non-HTML /robots.txt file exists.")
    aiCrawlers: dict[str, str] = Field(
        default_factory=dict,
        description="RFC 9309 status ('allowed', 'blocked', 'partial', 'unspecified') for 10 major AI crawlers.",
    )
    blockedAiCrawlers: list[str] = Field(default_factory=list, description="AI crawler user-agents explicitly blocked by robots.txt.")
    liveAiBotMatrix: dict[str, Any] = Field(
        default_factory=dict,
        description="Live HTTP simulation results across 6 AI crawlers (GPTBot, OAI-SearchBot, ClaudeBot, PerplexityBot, Google-Extended, Googlebot) vs Chrome baseline.",
    )
    liveAiBotSummary: dict[str, Any] = Field(
        default_factory=dict,
        description="Rollup of live AI-bot reachability, silent WAF blocks, edge provider, and robotsVsLiveMismatch flag.",
    )
    siteAvgAeoCitability: float = Field(default=0.0, description="Average 0-100 Answer-Engine Optimization (AEO) citability score across audited pages.")
    hasLlmsTxt: bool = Field(description="Whether a valid non-HTML /llms.txt exists.")
    llmsTxtValidFormat: bool = Field(description="Whether /llms.txt conforms to llmstxt.org Markdown H1 + link structure.")
    llmsTxtLinkCount: int = Field(description="Number of structured Markdown links inside /llms.txt.")
    hasLlmsFullTxt: bool = Field(description="Whether /llms-full.txt exists.")
    hasSitemap: bool = Field(description="Whether sitemap.xml (or robots.txt Sitemap directive) was reachable.")
    sitemapEntryCount: int = Field(description="Count of <loc> entries found in the inspected sitemap.")
    jsonLdTypes: list[str] = Field(default_factory=list, description="Schema.org @type values detected in JSON-LD blocks.")
    schemaValidationIssues: list[dict[str, Any]] = Field(
        default_factory=list,
        description="Missing required Schema.org rich-result properties detected in JSON-LD blocks.",
    )
    wordCount: int = Field(description="Visible static HTML word count on the homepage.")
    csrRiskLevel: str = Field(description="Client-side rendering / JS-shell blindspot risk: 'low', 'medium', 'high', or 'unknown'.")
    textToHtmlRatio: float = Field(description="Ratio of visible text characters to raw HTML bytes.")
    discoveredSubpagesCount: int = Field(description="Count of key internal subpages discovered and inspected.")
    discoveredSubpages: list[dict[str, Any]] = Field(default_factory=list, description="Inspected key internal pages with per-page AEO citability scores.")
    recommendations: list[dict[str, Any]] = Field(default_factory=list, description="Prioritized remediation items with severity, category, and actionable message.")
    generatedLlmsTxt: str | None = Field(default=None, description="Ready-to-deploy llmstxt.org compliant /llms.txt file synthesized from live pages.")
    generatedRobotsTxtPatch: str | None = Field(default=None, description="Ready-to-paste robots.txt patch enabling core AI search bots while isolating private paths.")
    generatedJsonLd: dict[str, Any] | None = Field(default=None, description="Ready-to-embed Schema.org JSON-LD @graph object (Organization, WebSite, and real FAQPage if present).")
    generatedWafPatch: str | None = Field(default=None, description="Ready-to-paste Cloudflare/CDN WAF allowlist expression when live edge bot blocking is detected.")
    executiveAuditMarkdown: str | None = Field(default=None, description="Stakeholder-ready Markdown audit summary.")
    cloudScaleNote: str = Field(
        default="Single-site interactive audit complete. For multi-site batches, head-to-head competitor gap benchmarks, broken-link checks, and white-label print-to-PDF Agency HTML reports, run https://apify.com/lafa800/geo-ai-search-readiness-auditor",
        description="Guidance for scaling single-site MCP checks to bulk/agency cloud runs.",
    )
    errorCode: str | None = Field(default=None, description="Machine-readable error code when status is 'error' (e.g., WAF_BLOCKED_HTTP_403, UNREACHABLE_OR_TIMEOUT).")
    auditedAt: str = Field(description="UTC ISO-8601 timestamp of the audit.")


class AtsJobItem(BaseModel):
    jobId: str | None = Field(default=None, description="ATS-native job identifier.")
    title: str | None = Field(default=None, description="Job role title.")
    department: str | None = Field(default=None, description="Raw department name from the ATS board.")
    departmentCategory: str | None = Field(default=None, description="Normalized department bucket (Engineering, Sales, Data/AI, etc.).")
    seniorityLevel: str | None = Field(default=None, description="Normalized seniority level (Executive, Manager, Senior, Mid/IC, Entry).")
    location: str | None = Field(default=None, description="Listed job location string.")
    workplaceType: str | None = Field(default=None, description="Normalized workplace mode (Remote, Hybrid, On-site, Unspecified).")
    isRemote: bool = Field(default=False, description="Whether the listing indicates remote eligibility.")
    salaryMin: float | None = Field(default=None, description="Parsed minimum compensation amount if disclosed.")
    salaryMax: float | None = Field(default=None, description="Parsed maximum compensation amount if disclosed.")
    salaryCurrency: str | None = Field(default=None, description="ISO currency code for salary (e.g., USD, EUR, GBP).")
    salaryInterval: str | None = Field(default=None, description="Compensation interval (year, hour, month).")
    techSignals: list[str] = Field(default_factory=list, description="Detected B2B SaaS, cloud, data, and AI tech-stack buying-intent keywords.")
    publishedAt: str | None = Field(default=None, description="UTC ISO-8601 posting or update timestamp.")
    jobUrl: str | None = Field(default=None, description="Direct URL to the public job listing.")
    descriptionSnippet: str | None = Field(default=None, description="Plain-text excerpt of the job description.")


class AtsBoardResult(BaseModel):
    status: str = Field(description="Fetch outcome: 'ok', 'board_not_found', or 'board_error'.")
    atsProvider: str = Field(description="Resolved ATS provider ('greenhouse', 'ashby', 'lever', or 'unknown').")
    boardSlug: str = Field(description="Normalized ATS board slug.")
    companyName: str = Field(description="Human-readable company name derived from the board slug.")
    matchedJobCount: int = Field(description="Number of jobs returned after applying filters and max_jobs cap.")
    topTechSignals: dict[str, int] = Field(default_factory=dict, description="Frequency map of top B2B technology buying-intent signals across matched roles.")
    jobs: list[AtsJobItem] = Field(default_factory=list, description="Matched normalized job records.")
    errorMessage: str | None = Field(default=None, description="Diagnostic message when the board was not found or failed.")
    extractedAt: str = Field(description="UTC ISO-8601 extraction timestamp.")


class ShopifyProductItem(BaseModel):
    productId: int = Field(description="Shopify numeric product ID.")
    handle: str = Field(description="Shopify URL handle.")
    title: str = Field(description="Product title.")
    vendor: str = Field(description="Store vendor or brand.")
    productType: str = Field(description="Product category/type.")
    productUrl: str = Field(description="Canonical storefront product URL.")
    currency: str = Field(description="Store currency code (e.g., USD).")
    minPrice: float = Field(description="Lowest variant price.")
    maxPrice: float = Field(description="Highest variant price.")
    compareAtPrice: float | None = Field(default=None, description="Highest compare-at (original) price if discounted.")
    discountPct: float = Field(description="Calculated discount percentage relative to compareAtPrice.")
    inStock: bool = Field(description="Whether at least one variant is currently available.")
    availableVariantCount: int = Field(description="Number of in-stock variants.")
    variantCount: int = Field(description="Total variant count.")
    diffStatus: str = Field(description="Comparison state: 'baseline', 'new', 'price_drop', 'price_increase', 'restocked', 'out_of_stock' (or compound '_and_'), 'removed', or 'unchanged'.")
    previousPrice: float | None = Field(default=None, description="Prior minPrice when previous_snapshot was supplied.")
    priceDelta: float | None = Field(default=None, description="Signed price difference (minPrice - previousPrice).")
    priceDeltaPct: float | None = Field(default=None, description="Signed percentage price change.")
    tags: list[str] = Field(default_factory=list, description="Normalized Shopify product tags.")


class ShopifyCatalogResult(BaseModel):
    status: str = Field(description="Inspection outcome: 'ok' or 'error'.")
    storeDomain: str = Field(description="Normalized Shopify storefront domain.")
    currency: str = Field(description="Detected storefront currency from /meta.json (defaults to USD).")
    returnedCount: int = Field(description="Number of products returned after filtering.")
    diffSummary: dict[str, int] = Field(default_factory=dict, description="Counts of products grouped by diffStatus.")
    products: list[ShopifyProductItem] = Field(default_factory=list, description="Extracted and optionally diffed product records.")
    nextSnapshot: list[dict[str, Any]] = Field(
        default_factory=list,
        description="Compact baseline snapshot entries (storeDomain, productId, minPrice, inStock) that can be passed back as previous_snapshot on a subsequent run.",
    )
    errorCode: str | None = Field(default=None, description="Machine-readable error code when the store is non-Shopify or unreachable.")
    scrapedAt: str = Field(description="UTC ISO-8601 extraction timestamp.")


class FormDFilingItem(BaseModel):
    accessionNumber: str = Field(description="SEC EDGAR accession number.")
    cik: str = Field(description="SEC Central Index Key (10-digit zero-padded).")
    formType: str = Field(description="Filing type: 'D' (initial) or 'D/A' (amendment).")
    fileDate: str = Field(description="SEC filing date (YYYY-MM-DD).")
    companyName: str = Field(description="Legal issuer company name.")
    entityType: str = Field(description="Entity structure (e.g., Corporation, Limited Liability Company).")
    industryGroup: str = Field(description="SEC Form D industry group classification.")
    entityClassification: str = Field(description="Operating vs passive entity class (e.g., 'operating_startup', 'operating_company', 'spv_holding', 'real_estate_syndication', 'pooled_fund').")
    roundStage: str = Field(description="Inferred funding stage (e.g., 'Pre-Seed', 'Seed', 'Series A', 'SAFE / Convertible Bridge', 'Debt / Credit Facility').")
    isPooledInvestmentFund: bool = Field(description="Whether SEC metadata identifies the issuer as a pooled/hedge/PE fund.")
    state: str = Field(description="Issuer state/jurisdiction code.")
    city: str = Field(description="Issuer city.")
    phone: str = Field(description="Issuer public phone number from Form D.")
    totalOfferingAmountUsd: float | None = Field(default=None, description="Total offering size in USD (null if indefinite).")
    totalAmountSoldUsd: float | None = Field(default=None, description="Actual capital already sold/raised in USD.")
    totalInvestors: int | None = Field(default=None, description="Number of investors who have already invested.")
    relatedPersons: list[str] = Field(default_factory=list, description="Executive officers, directors, and promoters listed on Form D.")
    leadScore: int = Field(description="Deterministic 0-100 B2B operating-startup lead score.")
    filingUrl: str = Field(description="Direct link to the official SEC EDGAR filing index page.")


class SecFormDSearchResult(BaseModel):
    status: str = Field(description="Search outcome: 'ok' or 'error'.")
    dateRange: str = Field(description="Effective SEC filing date window queried (YYYY-MM-DD..YYYY-MM-DD).")
    totalEftsHits: int = Field(description="Total matching Form D filings reported by SEC EDGAR EFTS.")
    inspectedFilings: int = Field(description="Number of raw Form D XML documents fetched and parsed.")
    excludedPooledFundsCount: int = Field(description="Count of hedge/PE/VC pooled investment funds filtered out.")
    returnedCount: int = Field(description="Number of qualified filings returned.")
    filings: list[FormDFilingItem] = Field(default_factory=list, description="Qualified SEC Form D startup funding records.")
    errorMessage: str | None = Field(default=None, description="Diagnostic detail if SEC EDGAR was unreachable or returned an error.")
    queriedAt: str = Field(description="UTC ISO-8601 query timestamp.")
