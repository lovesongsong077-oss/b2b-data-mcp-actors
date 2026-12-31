from __future__ import annotations

import asyncio
import json
import re
import time
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urljoin, urlparse

import httpx
from bs4 import BeautifulSoup

DEFAULT_URLS = [
    "https://stripe.com",
    "https://apify.com",
    "https://python.org",
]

AI_CRAWLERS = [
    "GPTBot",
    "OAI-SearchBot",
    "ChatGPT-User",
    "ClaudeBot",
    "Claude-SearchBot",
    "PerplexityBot",
    "Google-Extended",
    "Applebot-Extended",
    "CCBot",
    "Bytespider",
]

CORE_SEARCH_AI_BOTS = {
    "GPTBot",
    "OAI-SearchBot",
    "ClaudeBot",
    "Claude-SearchBot",
    "PerplexityBot",
    "Google-Extended",
}

HIGH_VALUE_SCHEMA_TYPES = {
    "Organization",
    "WebSite",
    "Product",
    "SoftwareApplication",
    "FAQPage",
    "Article",
    "NewsArticle",
    "BlogPosting",
    "TechArticle",
    "HowTo",
    "BreadcrumbList",
    "LocalBusiness",
    "Service",
}

KEY_PAGE_PATTERNS: list[tuple[str, str, re.Pattern[str]]] = [
    ("Documentation", "docs", re.compile(r"^/(docs|documentation|developers|api|reference|guide|guides|manual)(/|$)", re.I)),
    ("Pricing", "pricing", re.compile(r"^/(pricing|plans|billing|enterprise)(/|$)", re.I)),
    ("Product", "product", re.compile(r"^/(product|products|features|solutions|platform|download|downloads)(/|$)", re.I)),
    ("About", "about", re.compile(r"^/(about|company|team|mission|story)(/|$)", re.I)),
    ("Resources", "blog", re.compile(r"^/(blog|news|resources|changelog|case-studies|customers)(/|$)", re.I)),
    ("Support", "faq", re.compile(r"^/(faq|help|support|security|trust|contact|community)(/|$)", re.I)),
]

SOCIAL_LINK_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"^https?://(?:www\.)?github\.com/[A-Za-z0-9_.-]+/?$", re.I),
    re.compile(r"^https?://(?:www\.)?linkedin\.com/company/[A-Za-z0-9_-]+/?$", re.I),
    re.compile(r"^https?://(?:www\.)?(?:x\.com|twitter\.com)/[A-Za-z0-9_]+/?$", re.I),
    re.compile(r"^https?://(?:www\.)?youtube\.com/(?:@|channel/|c/)[A-Za-z0-9_-]+/?$", re.I),
]


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def normalize_url(raw: str) -> tuple[str, str, str, str]:
    """Return (target_url, origin_url, domain, dedup_key)."""
    text = raw.strip()
    if not text:
        return "", "", "", ""
    if not re.match(r"^https?://", text, flags=re.IGNORECASE):
        text = f"https://{text}"
    parsed = urlparse(text)
    host = (parsed.netloc or parsed.path.split("/")[0]).strip().lower().rstrip(".")
    if not host or "." not in host:
        return "", "", "", ""
    scheme = parsed.scheme.lower() if parsed.scheme in ("http", "https") else "https"
    origin = f"{scheme}://{host}"
    path = parsed.path or "/"
    norm_path = path.rstrip("/") or "/"
    query = f"?{parsed.query}" if parsed.query else ""
    canon_host = host[4:] if host.startswith("www.") else host
    dedup_key = f"{canon_host}{norm_path}{query}"
    return f"{origin}{path}{query}", origin, host, dedup_key


def _looks_like_html(text: str, content_type: str) -> bool:
    ct = (content_type or "").lower()
    if "text/html" in ct:
        return True
    head = text.lstrip()[:300].lower()
    return head.startswith("<!doctype html") or head.startswith("<html") or "<body" in head


def parse_robots_txt(robots_text: str) -> tuple[dict[str, str], list[str]]:
    """Parse robots.txt per RFC 9309 group matching for AI crawlers on root `/`."""
    groups: list[tuple[list[str], list[tuple[str, str]]]] = []
    current_agents: list[str] = []
    current_rules: list[tuple[str, str]] = []
    sitemaps: list[str] = []

    for raw_line in robots_text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        key, val = [p.strip() for p in line.split(":", 1)]
        key_l = key.lower()
        if key_l == "sitemap" and val.startswith(("http://", "https://")):
            if val not in sitemaps:
                sitemaps.append(val)
        elif key_l == "user-agent":
            if current_rules:
                groups.append((current_agents, current_rules))
                current_agents = []
                current_rules = []
            current_agents.append(val.lower())
        elif key_l in ("allow", "disallow"):
            if current_agents:
                current_rules.append((key_l, val))

    if current_agents:
        groups.append((current_agents, current_rules))

    def eval_rules(rules: list[tuple[str, str]]) -> str:
        best_len = -1
        best_action: str | None = None
        for action, path in rules:
            if path == "":
                if action == "disallow" and best_len < 0:
                    best_len = 0
                    best_action = "allow"
                continue
            if path == "/" or path == "/*":
                matched_len = len(path)
                if matched_len > best_len or (matched_len == best_len and action == "allow"):
                    best_len = matched_len
                    best_action = action
        return "blocked" if best_action == "disallow" else "allowed"

    wildcard_rules: list[tuple[str, str]] = []
    for agents, rules in groups:
        if "*" in agents:
            wildcard_rules.extend(rules)

    crawler_map: dict[str, str] = {}
    for bot in AI_CRAWLERS:
        bot_l = bot.lower()
        specific_rules: list[tuple[str, str]] = []
        for agents, rules in groups:
            if bot_l in agents:
                specific_rules.extend(rules)
        if specific_rules:
            crawler_map[bot] = eval_rules(specific_rules)
        elif wildcard_rules:
            status = eval_rules(wildcard_rules)
            crawler_map[bot] = status if status == "blocked" else "allowed_via_wildcard"
        else:
            crawler_map[bot] = "unspecified"

    return crawler_map, sitemaps


def analyze_llms_txt(text: str | None, content_type: str) -> dict[str, Any]:
    if not text or not text.strip() or _looks_like_html(text, content_type):
        return {
            "exists": False,
            "valid": False,
            "hasH1": False,
            "hasSummaryQuote": False,
            "sectionCount": 0,
            "linkCount": 0,
            "approxTokens": 0,
        }
    lines = text.splitlines()
    has_h1 = any(re.match(r"^\s*#\s+\S+", ln) for ln in lines[:20])
    has_quote = any(re.match(r"^\s*>\s+\S+", ln) for ln in lines[:40])
    sections = sum(1 for ln in lines if re.match(r"^\s*##\s+\S+", ln))
    links = len(re.findall(r"\[[^\]]+\]\(https?://[^)]+\)", text))
    approx_tokens = max(1, len(text) // 4)
    valid = has_h1 and (links >= 1 or sections >= 1 or len(text.strip()) >= 80)
    return {
        "exists": True,
        "valid": valid,
        "hasH1": has_h1,
        "hasSummaryQuote": has_quote,
        "sectionCount": sections,
        "linkCount": links,
        "approxTokens": approx_tokens,
    }


def extract_jsonld_types(soup: BeautifulSoup) -> tuple[list[str], int]:
    types: set[str] = set()
    errors = 0

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            t = node.get("@type")
            if isinstance(t, str) and t.strip():
                types.add(t.strip())
            elif isinstance(t, list):
                for item in t:
                    if isinstance(item, str) and item.strip():
                        types.add(item.strip())
            for val in node.values():
                if isinstance(val, (dict, list)):
                    walk(val)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    for tag in soup.find_all("script", attrs={"type": re.compile(r"application/ld\+json", re.I)}):
        raw = (tag.string or tag.get_text() or "").strip()
        if not raw:
            continue
        try:
            walk(json.loads(raw))
        except Exception:
            errors += 1

    return sorted(types), errors


def assess_csr_risk(raw_html: str, soup: BeautifulSoup, word_count: int) -> tuple[str, float]:
    """Detect JS-only SPA shells that appear blank to non-rendering AI crawlers."""
    html_len = max(1, len(raw_html))
    clean_text = re.sub(r"\s+", " ", soup.get_text(" ", strip=True))
    ratio = round((len(clean_text) / html_len) * 100.0, 2)

    spa_empty_shell = bool(
        re.search(r'<div\s+id=["\'](?:root|app|__next)["\'][^>]*>\s*</div>', raw_html, re.I)
    )
    js_only_hint = bool(re.search(r"enable javascript to run this app|you need to enable javascript", raw_html, re.I))

    if word_count < 60 or js_only_hint or (spa_empty_shell and word_count < 150):
        return "high", ratio
    if word_count < 220 or (ratio < 1.5 and word_count < 400):
        return "medium", ratio
    return "low", ratio


def discover_candidate_links(
    soup: BeautifulSoup, base_url: str, domain: str, max_pages: int
) -> list[tuple[str, str]]:
    """Find up to max_pages high-signal internal links, prioritizing distinct categories first."""
    if max_pages <= 0:
        return []
    canon_dom = domain[4:] if domain.startswith("www.") else domain
    buckets: dict[str, list[tuple[str, str]]] = {}
    seen_urls: set[str] = set()

    for a in soup.find_all("a", href=True):
        href = str(a["href"]).strip()
        if not href or href.startswith(("#", "mailto:", "tel:", "javascript:")):
            continue
        abs_url = urljoin(base_url, href)
        p = urlparse(abs_url)
        h = p.netloc.lower()
        h_canon = h[4:] if h.startswith("www.") else h
        if h_canon != canon_dom or p.scheme not in ("http", "https"):
            continue
        clean_url = f"{p.scheme}://{p.netloc}{p.path.rstrip('/') or '/'}"
        if clean_url in seen_urls or p.path in ("", "/"):
            continue
        for cat_label, cat_key, pattern in KEY_PAGE_PATTERNS:
            if pattern.match(p.path):
                bucket = buckets.setdefault(cat_key, [])
                if len(bucket) < 2:
                    seen_urls.add(clean_url)
                    bucket.append((cat_label, clean_url))
                break

    # Round-robin across distinct categories so /llms.txt covers full site breadth
    found: list[tuple[str, str]] = []
    cat_order = [ck for _, ck, _ in KEY_PAGE_PATTERNS if ck in buckets]
    for idx in range(2):
        for ck in cat_order:
            if idx < len(buckets[ck]):
                found.append(buckets[ck][idx])
                if len(found) >= max_pages:
                    return found
    return found


def extract_social_same_as(soup: BeautifulSoup) -> list[str]:
    same_as: list[str] = []
    seen: set[str] = set()
    for a in soup.find_all("a", href=True):
        href = str(a["href"]).strip().split("?")[0]
        for pat in SOCIAL_LINK_PATTERNS:
            if pat.match(href) and href.lower() not in seen:
                seen.add(href.lower())
                same_as.append(href)
                break
        if len(same_as) >= 6:
            break
    return same_as


def extract_faq_pairs(soup: BeautifulSoup) -> list[tuple[str, str]]:
    """Extract real Q&A pairs from <details><summary> blocks if present (zero invented text)."""
    pairs: list[tuple[str, str]] = []
    for det in soup.find_all("details")[:6]:
        summ = det.find("summary")
        if not summ:
            continue
        q = summ.get_text(" ", strip=True)[:180]
        full = det.get_text(" ", strip=True)
        ans = full[len(q):].strip()[:400] if full.startswith(q) else full[:400]
        if len(q) >= 8 and len(ans) >= 15:
            pairs.append((q, ans))
    return pairs


def synthesize_fix_pack(
    *,
    brand_name: str,
    domain: str,
    final_url: str,
    meta_desc: str | None,
    og_image: str | None,
    social_links: list[str],
    faq_pairs: list[tuple[str, str]],
    discovered_pages: list[dict[str, Any]],
    ai_crawlers: dict[str, str],
    sitemap_url: str | None,
    score: int,
    grade: str,
    subscores: dict[str, int],
    csr_risk: str,
    recommendations: list[dict[str, str]],
) -> dict[str, Any]:
    """Generate ready-to-deploy /llms.txt, robots.txt patch, Schema.org JSON-LD, and executive report."""
    # 1. Spec-compliant /llms.txt (https://llmstxt.org)
    summary_line = (
        meta_desc.strip()
        if meta_desc and len(meta_desc.strip()) >= 15
        else f"Official web presence and core resources for {brand_name} ({domain})."
    )
    llms_lines = [
        f"# {brand_name}",
        "",
        f"> {summary_line}",
        "",
        "## Core Pages",
        f"- [Homepage]({final_url}): {summary_line}",
    ]
    by_cat: dict[str, list[dict[str, Any]]] = {}
    for pg in discovered_pages:
        if pg.get("httpStatus") == 200:
            by_cat.setdefault(pg["category"], []).append(pg)
    for cat, pages in by_cat.items():
        llms_lines.append("")
        llms_lines.append(f"## {cat}")
        for pg in pages:
            title = pg.get("title") or cat
            desc = pg.get("description") or f"{brand_name} {cat.lower()} page"
            llms_lines.append(f"- [{title}]({pg['url']}): {desc}")
    if sitemap_url:
        llms_lines.extend(["", "## Machine-Readable Indexes", f"- [XML Sitemap]({sitemap_url}): Complete crawlable URL index."])
    generated_llms_txt = "\n".join(llms_lines) + "\n"

    # 2. Safe robots.txt AI-crawler patch
    robots_lines = [
        "# Recommended AI Search Crawler Rules (add to /robots.txt)",
        "# Allows major AI search & citation bots while keeping private paths disallowed.",
    ]
    for bot in ("OAI-SearchBot", "PerplexityBot", "Claude-SearchBot", "GPTBot", "ClaudeBot", "Google-Extended"):
        st = ai_crawlers.get(bot, "unspecified")
        note = " # currently blocked" if st == "blocked" else ""
        robots_lines.extend([
            f"User-agent: {bot}{note}",
            "Allow: /",
            "Disallow: /admin/",
            "Disallow: /api/internal/",
            "",
        ])
    robots_lines.append(f"Sitemap: {sitemap_url or f'https://{domain}/sitemap.xml'}")
    generated_robots_patch = "\n".join(robots_lines) + "\n"

    # 3. Valid Schema.org JSON-LD @graph (zero invented placeholders)
    org_node: dict[str, Any] = {
        "@type": "Organization",
        "@id": f"{final_url.rstrip('/')}/#organization",
        "name": brand_name,
        "url": final_url,
    }
    if meta_desc:
        org_node["description"] = meta_desc
    if og_image:
        org_node["logo"] = og_image
    if social_links:
        org_node["sameAs"] = social_links

    website_node: dict[str, Any] = {
        "@type": "WebSite",
        "@id": f"{final_url.rstrip('/')}/#website",
        "name": brand_name,
        "url": final_url,
        "publisher": {"@id": org_node["@id"]},
    }
    graph: list[dict[str, Any]] = [org_node, website_node]
    if faq_pairs:
        graph.append(
            {
                "@type": "FAQPage",
                "mainEntity": [
                    {
                        "@type": "Question",
                        "name": q,
                        "acceptedAnswer": {"@type": "Answer", "text": a},
                    }
                    for q, a in faq_pairs
                ],
            }
        )
    generated_json_ld = {"@context": "https://schema.org", "@graph": graph}

    # 4. Client-ready Markdown Executive Audit Report
    blocked_list = [b for b, st in ai_crawlers.items() if st == "blocked"]
    rep = [
        f"# GEO & AI Search Readiness Audit — {brand_name} (`{domain}`)",
        "",
        f"- **Overall GEO Score**: **{score}/100 ({grade})**",
        f"- **Pillar Breakdown**: AI Crawlers `{subscores['aiCrawler']}/25` · `/llms.txt` `{subscores['llmsTxt']}/25` · Structured Data `{subscores['structuredData']}/25` · Citation Extractability `{subscores['citation']}/25`",
        f"- **JS-Shell / CSR Risk**: `{csr_risk.upper()}`",
        f"- **Blocked AI Crawlers**: {', '.join(blocked_list) if blocked_list else 'None'}",
        f"- **Key Pages Discovered**: {len(by_cat)} category group(s), {sum(len(v) for v in by_cat.values())} live subpage(s)",
        "",
        "## Prioritized Action Plan",
    ]
    if recommendations:
        for idx, rec in enumerate(recommendations, start=1):
            rep.append(f"{idx}. **[{rec['severity'].upper()} · {rec['category']}]** {rec['action']}")
    else:
        rep.append("All core GEO and AI-search readiness checks passed with no high-priority gaps.")
    rep.extend([
        "",
        "## Ready-to-Deploy Assets Included",
        "- `generatedLlmsTxt`: Save directly to `/llms.txt` at your domain root.",
        "- `generatedRobotsTxtPatch`: Merge into `/robots.txt` to enable AI search citation crawlers.",
        "- `generatedJsonLd`: Embed inside `<script type=\"application/ld+json\">` on your homepage.",
    ])

    return {
        "generatedLlmsTxt": generated_llms_txt,
        "generatedRobotsTxtPatch": generated_robots_patch,
        "generatedJsonLd": generated_json_ld,
        "executiveAuditMarkdown": "\n".join(rep) + "\n",
    }


def _score_to_grade(score: int) -> str:
    if score >= 90:
        return "A+"
    if score >= 80:
        return "A"
    if score >= 70:
        return "B"
    if score >= 55:
        return "C"
    if score >= 40:
        return "D"
    return "F"


async def _safe_get(
    client: httpx.AsyncClient, url: str, timeout_secs: float
) -> httpx.Response | None:
    try:
        return await client.get(url, timeout=timeout_secs, follow_redirects=True)
    except httpx.HTTPError:
        return None


async def _probe_subpage(
    client: httpx.AsyncClient,
    category: str,
    url: str,
    timeout_secs: float,
    homepage_desc: str | None = None,
) -> dict[str, Any]:
    resp = await _safe_get(client, url, min(7.0, timeout_secs))
    if resp is None:
        return {"category": category, "url": url, "httpStatus": None, "title": None, "description": None}
    title = None
    desc = None
    if resp.status_code == 200:
        sub_soup = BeautifulSoup(resp.text[:160_000], "html.parser")
        t_tag = sub_soup.find("title")
        if t_tag:
            title = t_tag.get_text(" ", strip=True)[:120]
        m_tag = sub_soup.find("meta", attrs={"name": re.compile(r"^description$", re.I)})
        raw_meta = str(m_tag["content"]).strip()[:200] if (m_tag and m_tag.get("content")) else None
        # If subpage omits or duplicates the generic site-wide meta description, extract its real lead paragraph
        if raw_meta and (not homepage_desc or raw_meta.lower() != homepage_desc.strip().lower()):
            desc = raw_meta
        else:
            container = sub_soup.find(["main", "article"]) or sub_soup
            for p_tag in container.find_all("p", limit=8):
                ptxt = re.sub(r"\s+", " ", p_tag.get_text(" ", strip=True)).strip()
                if len(ptxt) >= 35 and not ptxt.lower().startswith(("notice:", "cookie", "javascript")):
                    desc = (ptxt[:180].rsplit(" ", 1)[0].rstrip(".,;:") + "...") if len(ptxt) > 180 else ptxt
                    break
            if not desc:
                h1 = container.find("h1")
                if h1:
                    desc = re.sub(r"\s+", " ", h1.get_text(" ", strip=True)).strip()[:180]
                elif raw_meta:
                    desc = raw_meta
    return {
        "category": category,
        "url": str(resp.url),
        "httpStatus": resp.status_code,
        "title": title,
        "description": desc,
    }


def _make_error_record(
    raw_url: str,
    domain: str,
    error_code: str,
    audited_at: str,
    *,
    final_url: str | None = None,
    http_status: int | None = None,
    response_time_ms: int | None = None,
) -> dict[str, Any]:
    return {
        "inputUrl": raw_url,
        "finalUrl": final_url,
        "domain": domain,
        "status": "error",
        "billable": False,
        "httpStatus": http_status,
        "responseTimeMs": response_time_ms,
        "geoReadinessScore": 0,
        "grade": "F",
        "aiCrawlerAccessScore": 0,
        "llmsTxtScore": 0,
        "structuredDataScore": 0,
        "citationContentScore": 0,
        "csrRiskLevel": "unknown",
        "textToHtmlRatio": 0.0,
        "hasRobotsTxt": False,
        "aiCrawlers": {},
        "blockedAiCrawlers": [],
        "hasLlmsTxt": False,
        "llmsTxtValid": False,
        "llmsTxtLinkCount": 0,
        "llmsTxtApproxTokens": 0,
        "hasLlmsFullTxt": False,
        "schemaTypes": [],
        "schemaErrors": 0,
        "hasSitemap": False,
        "sitemapUrl": None,
        "sitemapEntryCount": 0,
        "discoveredKeyPages": [],
        "metaTitle": None,
        "metaDescription": None,
        "canonicalUrl": None,
        "metaRobots": None,
        "xRobotsTag": None,
        "hasOpenGraph": False,
        "hasHttps": False,
        "hasHsts": False,
        "h1Count": 0,
        "h2Count": 0,
        "wordCount": 0,
        "listAndTableCount": 0,
        "hasSemanticHtml": False,
        "hasFreshnessTimestamp": False,
        "recommendations": [],
        "generatedLlmsTxt": None,
        "generatedRobotsTxtPatch": None,
        "generatedJsonLd": None,
        "executiveAuditMarkdown": None,
        "errorCode": error_code,
        "auditedAt": audited_at,
    }


async def audit_geo_url(
    raw_url: str,
    *,
    client: httpx.AsyncClient,
    generate_fix_pack: bool = True,
    max_discovery_pages: int = 4,
    check_sitemap: bool = True,
    check_llms_full: bool = True,
    timeout_secs: float = 12.0,
) -> dict[str, Any]:
    audited_at = utc_now_iso()
    target_url, origin, domain, _ = normalize_url(raw_url)
    if not target_url:
        return _make_error_record(raw_url, raw_url.strip(), "INVALID_URL", audited_at)

    t0 = time.perf_counter()
    home_task = _safe_get(client, target_url, timeout_secs)
    robots_task = _safe_get(client, f"{origin}/robots.txt", min(8.0, timeout_secs))
    llms_task = _safe_get(client, f"{origin}/llms.txt", min(8.0, timeout_secs))
    llms_full_task = (
        _safe_get(client, f"{origin}/llms-full.txt", min(8.0, timeout_secs))
        if check_llms_full
        else asyncio.sleep(0, result=None)
    )

    home_resp, robots_resp, llms_resp, llms_full_resp = await asyncio.gather(
        home_task, robots_task, llms_task, llms_full_task
    )
    elapsed_ms = int((time.perf_counter() - t0) * 1000)

    if home_resp is None or home_resp.status_code >= 400:
        if home_resp is None:
            err_code = "UNREACHABLE_OR_TIMEOUT"
        elif home_resp.status_code in (403, 429, 503):
            err_code = f"WAF_BLOCKED_HTTP_{home_resp.status_code}"
        else:
            err_code = f"HTTP_{home_resp.status_code}"
        return _make_error_record(
            raw_url,
            domain,
            err_code,
            audited_at,
            final_url=str(home_resp.url) if home_resp is not None else None,
            http_status=home_resp.status_code if home_resp is not None else None,
            response_time_ms=elapsed_ms,
        )

    final_url = str(home_resp.url)
    has_https = final_url.startswith("https://")
    has_hsts = "strict-transport-security" in {k.lower() for k in home_resp.headers.keys()}
    x_robots = home_resp.headers.get("x-robots-tag")

    # 1. robots.txt & AI crawler permissions
    has_robots = False
    ai_crawlers: dict[str, str] = {bot: "unspecified" for bot in AI_CRAWLERS}
    sitemaps: list[str] = []
    if (
        robots_resp is not None
        and robots_resp.status_code == 200
        and not _looks_like_html(robots_resp.text, robots_resp.headers.get("content-type", ""))
    ):
        has_robots = True
        ai_crawlers, sitemaps = parse_robots_txt(robots_resp.text)

    blocked_bots = [b for b, st in ai_crawlers.items() if st == "blocked"]

    # 2. /llms.txt and /llms-full.txt
    llms_info = analyze_llms_txt(
        llms_resp.text if (llms_resp is not None and llms_resp.status_code == 200) else None,
        llms_resp.headers.get("content-type", "") if llms_resp is not None else "",
    )
    has_llms_full = False
    if (
        llms_full_resp is not None
        and llms_full_resp.status_code == 200
        and len(llms_full_resp.text.strip()) >= 80
        and not _looks_like_html(
            llms_full_resp.text, llms_full_resp.headers.get("content-type", "")
        )
    ):
        has_llms_full = True

    # 3. HTML Parse before mutating DOM
    raw_html = home_resp.text[:800_000]
    soup = BeautifulSoup(raw_html, "html.parser")

    title_tag = soup.find("title")
    meta_title = title_tag.get_text(" ", strip=True)[:200] if title_tag else None

    def _meta(name: str, attr: str = "name") -> str | None:
        tag = soup.find("meta", attrs={attr: re.compile(f"^{re.escape(name)}$", re.I)})
        if tag and tag.get("content"):
            return str(tag["content"]).strip()[:300]
        return None

    meta_desc = _meta("description")
    meta_robots = _meta("robots")
    og_site_name = _meta("og:site_name", attr="property")
    og_title = _meta("og:title", attr="property")
    og_desc = _meta("og:description", attr="property")
    og_image = _meta("og:image", attr="property")
    has_og = bool(og_title and og_desc)

    canonical_tag = soup.find(
        "link",
        attrs={"rel": lambda r: r and "canonical" in (r if isinstance(r, list) else [r])},
    )
    canonical_url = (
        str(canonical_tag["href"]).strip()
        if canonical_tag and canonical_tag.get("href")
        else None
    )

    schema_types, schema_errors = extract_jsonld_types(soup)
    social_links = extract_social_same_as(soup)
    faq_pairs = extract_faq_pairs(soup)

    h1_count = len(soup.find_all("h1"))
    h2_count = len(soup.find_all("h2"))
    list_table_count = len(soup.find_all(["ul", "ol", "table", "dl"]))
    has_semantic_html = bool(soup.find(["main", "article", "section"]))
    has_freshness = bool(
        soup.find("time")
        or _meta("article:modified_time", attr="property")
        or _meta("article:published_time", attr="property")
        or ("dateModified" in raw_html[:400_000])
    )

    candidate_links = (
        discover_candidate_links(soup, final_url, domain, max_discovery_pages)
        if generate_fix_pack and max_discovery_pages > 0
        else []
    )

    # Run sitemap check + key subpage discovery concurrently
    sitemap_url_cand = sitemaps[0] if sitemaps else f"{origin}/sitemap.xml"
    sm_coro = (
        _safe_get(client, sitemap_url_cand, min(7.0, timeout_secs))
        if check_sitemap
        else asyncio.sleep(0, result=None)
    )
    sub_coros = [_probe_subpage(client, cat, u, timeout_secs, homepage_desc=meta_desc) for cat, u in candidate_links]
    gather_res = await asyncio.gather(sm_coro, *sub_coros)
    sm_resp = gather_res[0]
    discovered_pages: list[dict[str, Any]] = list(gather_res[1:])

    has_sitemap = False
    sitemap_url: str | None = sitemaps[0] if sitemaps else None
    sitemap_entry_count = 0
    if sm_resp is not None and sm_resp.status_code == 200:
        sm_text = sm_resp.text[:500_000]
        body_head = sm_text.lstrip()[:400].lower()
        if "<urlset" in body_head or "<sitemapindex" in body_head or "<?xml" in body_head:
            has_sitemap = True
            sitemap_url = str(sm_resp.url)
            sitemap_entry_count = len(re.findall(r"<loc>", sm_text, re.I))

    # Clean visible text & CSR risk
    for junk in soup(["script", "style", "noscript", "svg"]):
        junk.decompose()
    visible_text = soup.get_text(" ", strip=True)
    word_count = len(re.findall(r"\b\w+\b", visible_text))
    csr_risk, text_to_html_ratio = assess_csr_risk(raw_html, soup, word_count)

    # --- Deterministic Scoring (0-100 across 4 x 25-point pillars) ---
    recs: list[dict[str, str]] = []

    p1 = 0
    if has_robots:
        p1 += 5
    else:
        recs.append({"severity": "medium", "category": "ai_crawlers", "action": "Publish /robots.txt declaring crawl rules and Sitemap location (see generatedRobotsTxtPatch)."})
    core_blocked = [b for b in CORE_SEARCH_AI_BOTS if ai_crawlers.get(b) == "blocked"]
    if len(core_blocked) == 0:
        p1 += 15
    elif len(core_blocked) <= 2:
        p1 += 8
        recs.append({"severity": "high", "category": "ai_crawlers", "action": f"Unblock core AI search crawlers in /robots.txt: {', '.join(sorted(core_blocked))}."})
    else:
        recs.append({"severity": "high", "category": "ai_crawlers", "action": f"Multiple core AI crawlers are blocked ({', '.join(sorted(core_blocked))}), preventing AI search indexing."})
    noindex_flag = any("noindex" in (v or "").lower() or "noai" in (v or "").lower() for v in (meta_robots, x_robots))
    if not noindex_flag:
        p1 += 5
    else:
        recs.append({"severity": "high", "category": "ai_crawlers", "action": "Remove restrictive noindex/noai directives from meta robots or X-Robots-Tag headers."})

    p2 = 0
    if llms_info["exists"]:
        p2 += 12
        if llms_info["valid"]:
            p2 += 8
        else:
            recs.append({"severity": "medium", "category": "llms_txt", "action": "Format /llms.txt with H1 title, blockquote summary, H2 sections, and curated Markdown links (see generatedLlmsTxt)."})
    else:
        recs.append({"severity": "high", "category": "llms_txt", "action": "Deploy /llms.txt at the domain root so AI agents can index key docs and pricing (ready-to-deploy file provided in generatedLlmsTxt)."})
    if has_llms_full:
        p2 += 5
    elif llms_info["exists"]:
        recs.append({"severity": "low", "category": "llms_txt", "action": "Add /llms-full.txt with consolidated plain-Markdown docs for single-shot RAG retrieval."})

    p3 = 0
    high_val_found = [t for t in schema_types if t in HIGH_VALUE_SCHEMA_TYPES]
    if schema_types and schema_errors == 0:
        p3 += 8 + min(5, len(high_val_found) * 2)
    elif schema_types:
        p3 += 5
        recs.append({"severity": "medium", "category": "structured_data", "action": f"Fix {schema_errors} invalid JSON-LD block(s) so AI parsers can extract entity graphs cleanly."})
    else:
        recs.append({"severity": "high", "category": "structured_data", "action": "Embed valid JSON-LD Schema.org markup (ready-to-paste @graph provided in generatedJsonLd)."})
    if has_sitemap:
        p3 += 5
    else:
        recs.append({"severity": "medium", "category": "structured_data", "action": "Expose a valid XML /sitemap.xml and declare it inside /robots.txt."})
    if canonical_url:
        p3 += 3
    else:
        recs.append({"severity": "low", "category": "structured_data", "action": "Add a self-referencing <link rel='canonical'> tag."})
    if meta_title and meta_desc and has_og:
        p3 += 4
    else:
        recs.append({"severity": "medium", "category": "structured_data", "action": "Complete meta title, meta description, and OpenGraph (og:title, og:description) tags."})
    p3 = min(25, p3)

    p4 = 0
    if word_count >= 300 and csr_risk == "low":
        p4 += 8
    elif word_count >= 100:
        p4 += 4
        recs.append({"severity": "medium", "category": "citation_content", "action": f"Server-rendered copy is thin ({word_count} words, CSR risk: {csr_risk}); add SSR/SSG substantive facts so non-JS AI bots can cite your pages."})
    else:
        recs.append({"severity": "high", "category": "citation_content", "action": f"JS-only shell risk ({word_count} server-rendered words, CSR risk: {csr_risk}); enable SSR/SSG or prerendering for AI search crawlers."})
    if h1_count == 1 and h2_count >= 2:
        p4 += 6
    elif h1_count >= 1:
        p4 += 3
        recs.append({"severity": "low", "category": "citation_content", "action": "Use one primary <h1> and structured <h2>/<h3> subsections matching buyer questions."})
    else:
        recs.append({"severity": "medium", "category": "citation_content", "action": "Add a clear primary <h1> heading and descriptive <h2> sections."})
    if list_table_count >= 2:
        p4 += 4
    else:
        recs.append({"severity": "low", "category": "citation_content", "action": "Include scannable comparison tables, specs lists, or FAQ blocks favored by answer engines."})
    if has_semantic_html:
        p4 += 3
    if has_https:
        p4 += 2
    if has_hsts or has_freshness:
        p4 += 2
    p4 = min(25, p4)

    total_score = p1 + p2 + p3 + p4
    grade = _score_to_grade(total_score)

    brand_name = (
        og_site_name
        or (meta_title.split("|")[0].split("—")[0].split(" - ")[0].strip() if meta_title else "")
        or domain.split(".")[0].capitalize()
    )

    fix_pack = (
        synthesize_fix_pack(
            brand_name=brand_name,
            domain=domain,
            final_url=final_url,
            meta_desc=meta_desc or og_desc,
            og_image=og_image,
            social_links=social_links,
            faq_pairs=faq_pairs,
            discovered_pages=discovered_pages,
            ai_crawlers=ai_crawlers,
            sitemap_url=sitemap_url,
            score=total_score,
            grade=grade,
            subscores={"aiCrawler": p1, "llmsTxt": p2, "structuredData": p3, "citation": p4},
            csr_risk=csr_risk,
            recommendations=recs,
        )
        if generate_fix_pack
        else {
            "generatedLlmsTxt": None,
            "generatedRobotsTxtPatch": None,
            "generatedJsonLd": None,
            "executiveAuditMarkdown": None,
        }
    )

    return {
        "inputUrl": raw_url,
        "finalUrl": final_url,
        "domain": domain,
        "status": "ok",
        "billable": True,
        "httpStatus": home_resp.status_code,
        "responseTimeMs": elapsed_ms,
        "geoReadinessScore": total_score,
        "grade": grade,
        "aiCrawlerAccessScore": p1,
        "llmsTxtScore": p2,
        "structuredDataScore": p3,
        "citationContentScore": p4,
        "csrRiskLevel": csr_risk,
        "textToHtmlRatio": text_to_html_ratio,
        "hasRobotsTxt": has_robots,
        "aiCrawlers": ai_crawlers,
        "blockedAiCrawlers": blocked_bots,
        "hasLlmsTxt": llms_info["exists"],
        "llmsTxtValid": llms_info["valid"],
        "llmsTxtLinkCount": llms_info["linkCount"],
        "llmsTxtApproxTokens": llms_info["approxTokens"],
        "hasLlmsFullTxt": has_llms_full,
        "schemaTypes": schema_types,
        "schemaErrors": schema_errors,
        "hasSitemap": has_sitemap,
        "sitemapUrl": sitemap_url,
        "sitemapEntryCount": sitemap_entry_count,
        "discoveredKeyPages": discovered_pages,
        "metaTitle": meta_title,
        "metaDescription": meta_desc,
        "canonicalUrl": canonical_url,
        "metaRobots": meta_robots,
        "xRobotsTag": x_robots,
        "hasOpenGraph": has_og,
        "hasHttps": has_https,
        "hasHsts": has_hsts,
        "h1Count": h1_count,
        "h2Count": h2_count,
        "wordCount": word_count,
        "listAndTableCount": list_table_count,
        "hasSemanticHtml": has_semantic_html,
        "hasFreshnessTimestamp": has_freshness,
        "recommendations": recs,
        **fix_pack,
        "errorCode": None,
        "auditedAt": audited_at,
    }


def build_benchmark_summary(records: list[dict[str, Any]]) -> str:
    ok_recs = sorted(
        [r for r in records if r.get("status") == "ok"],
        key=lambda x: x.get("geoReadinessScore", 0),
        reverse=True,
    )
    err_recs = [r for r in records if r.get("status") != "ok"]
    if not ok_recs:
        return "# GEO Benchmark Summary\n\nNo reachable websites were audited in this run.\n"

    avg_score = round(sum(r["geoReadinessScore"] for r in ok_recs) / len(ok_recs), 1)
    llms_pct = round((sum(1 for r in ok_recs if r["hasLlmsTxt"]) / len(ok_recs)) * 100.0, 1)
    schema_pct = round((sum(1 for r in ok_recs if r["schemaTypes"]) / len(ok_recs)) * 100.0, 1)

    lines = [
        "# GEO & AI Search Readiness — Cross-Site Benchmark Report",
        "",
        f"- **Audited Sites**: {len(ok_recs)} reachable ({len(err_recs)} unreachable/blocked at $0.00)",
        f"- **Fleet Average Score**: **{avg_score}/100** · `/llms.txt` Adoption: **{llms_pct}%** · JSON-LD Adoption: **{schema_pct}%**",
        "",
        "| Rank | Domain | GEO Score | Grade | CSR Risk | `/llms.txt` | Blocked AI Bots | Schema Types | Top Action |",
        "|---:|---|---:|---|---|---|---|---|---|",
    ]
    for i, r in enumerate(ok_recs, start=1):
        top_act = r["recommendations"][0]["action"] if r.get("recommendations") else "All checks healthy"
        blocked = ", ".join(r.get("blockedAiCrawlers") or []) or "None"
        schemas = ", ".join((r.get("schemaTypes") or [])[:3]) or "None"
        lines.append(
            f"| {i} | `{r['domain']}` | **{r['geoReadinessScore']}** | {r['grade']} | {r['csrRiskLevel']} | "
            f"{'Yes' if r['hasLlmsTxt'] else 'No'} | {blocked} | {schemas} | {top_act} |"
        )
    return "\n".join(lines) + "\n"
