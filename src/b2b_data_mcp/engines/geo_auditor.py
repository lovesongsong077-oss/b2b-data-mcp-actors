from __future__ import annotations

import asyncio
import ipaddress
import json
import re
import socket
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

CHROME_BASELINE_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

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

LIVE_SIMULATED_BOTS: dict[str, str] = {
    "GPTBot": "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)",
    "OAI-SearchBot": "OAI-SearchBot/1.0; +https://openai.com/searchbot",
    "ClaudeBot": "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ClaudeBot/1.0; +claudebot@anthropic.com)",
    "PerplexityBot": "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; PerplexityBot/1.0; +https://perplexity.ai/perplexitybot)",
    "Google-Extended": "Mozilla/5.0 (compatible; Google-Extended)",
    "Googlebot": "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
}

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

# Required properties per Schema.org type for rich-result & entity-graph eligibility
SCHEMA_REQUIRED_FIELDS: dict[str, tuple[tuple[str, ...], ...]] = {
    "Organization": (("name",), ("url",)),
    "WebSite": (("name",), ("url",)),
    "Product": (("name",), ("offers", "description")),
    "SoftwareApplication": (("name",), ("applicationCategory", "operatingSystem", "offers")),
    "FAQPage": (("mainEntity",),),
    "Article": (("headline", "name"), ("author", "publisher"), ("datePublished", "dateModified")),
    "BlogPosting": (("headline", "name"), ("author", "publisher"), ("datePublished", "dateModified")),
    "NewsArticle": (("headline", "name"), ("author", "publisher"), ("datePublished", "dateModified")),
    "TechArticle": (("headline", "name"), ("author", "publisher")),
    "HowTo": (("name",), ("step",)),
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

WAF_CHALLENGE_SIGNATURES = (
    "just a moment...",
    "cf-browser-verification",
    "attention required! | cloudflare",
    "verify you are human",
    "checking your browser before accessing",
    "datadome",
    "perimeterx",
    "px-captcha",
    "access to this page has been denied",
    "enable javascript and cookies to continue",
)

BLOCKED_HOSTNAMES = {"localhost", "metadata.google.internal", "metadata"}
BLOCKED_SUFFIXES = (".local", ".internal", ".localhost", ".lan", ".home", ".corp")


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _is_non_public_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return True
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


async def is_public_host(host: str) -> bool:
    """Strict SSRF guard blocking private/loopback/IMDS/internal targets."""
    h = host.strip().lower().rstrip(".")
    if not h or h in BLOCKED_HOSTNAMES or any(h.endswith(s) for s in BLOCKED_SUFFIXES):
        return False
    # Strip port if present
    if ":" in h and not h.startswith("["):
        h = h.split(":", 1)[0]
    h = h.strip("[]")
    try:
        ip = ipaddress.ip_address(h)
        return not _is_non_public_ip(str(ip))
    except ValueError:
        pass
    try:
        loop = asyncio.get_running_loop()
        infos = await asyncio.wait_for(
            loop.getaddrinfo(h, None, type=socket.SOCK_STREAM), timeout=3.0
        )
        if not infos:
            return False
        for info in infos:
            addr = info[4][0]
            if _is_non_public_ip(addr):
                return False
        return True
    except Exception:
        # Unresolvable DNS will safely fail in HTTP fetch ($0), unless obviously internal
        return "." in h


def normalize_url(raw: str) -> tuple[str, str, str, str]:
    """Return (target_url, origin_url, domain, dedup_key)."""
    text = raw.strip()
    if not text:
        return "", "", "", ""
    # Reject explicitly dangerous non-HTTP(S) schemes before adding https://
    if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", text) and not re.match(
        r"^https?://", text, flags=re.IGNORECASE
    ):
        return "", "", "", ""
    if not re.match(r"^https?://", text, flags=re.IGNORECASE):
        text = f"https://{text}"
    parsed = urlparse(text)
    host = (parsed.netloc or parsed.path.split("/")[0]).strip().lower().rstrip(".")
    host_no_port = host.split(":", 1)[0] if (":" in host and not host.startswith("[")) else host
    if not host_no_port:
        return "", "", "", ""
    # Allow explicit IP strings to pass into SSRF check (which returns SSRF_BLOCKED cleanly)
    is_ip = False
    try:
        ipaddress.ip_address(host_no_port.strip("[]"))
        is_ip = True
    except ValueError:
        pass
    if not is_ip and "." not in host_no_port and host_no_port != "localhost":
        return "", "", "", ""
    scheme = parsed.scheme.lower() if parsed.scheme in ("http", "https") else "https"
    origin = f"{scheme}://{host}"
    path = parsed.path or "/"
    norm_path = path.rstrip("/") or "/"
    query = f"?{parsed.query}" if parsed.query else ""
    canon_host = host_no_port[4:] if host_no_port.startswith("www.") else host_no_port
    dedup_key = f"{canon_host}{norm_path}{query}"
    return f"{origin}{path}{query}", origin, host_no_port, dedup_key


def _looks_like_html(text: str, content_type: str) -> bool:
    ct = (content_type or "").lower()
    if "text/html" in ct:
        return True
    head = text.lstrip()[:300].lower()
    return head.startswith("<!doctype html") or head.startswith("<html") or "<body" in head


def _detect_edge_provider(headers: httpx.Headers) -> str | None:
    srv = (headers.get("server") or "").lower()
    if "cf-ray" in headers or "cloudflare" in srv:
        return "Cloudflare"
    if "x-vercel-id" in headers or "vercel" in srv:
        return "Vercel"
    if "x-amz-cf-id" in headers or "cloudfront" in (headers.get("via") or "").lower():
        return "AWS CloudFront"
    if "x-served-by" in headers and "cache-" in (headers.get("x-served-by") or "").lower():
        return "Fastly"
    if "akamai" in srv or "x-akamai-transformed" in headers:
        return "Akamai"
    if "datadome" in srv or "x-datadome" in headers:
        return "DataDome"
    if "netlify" in srv or "x-nf-request-id" in headers:
        return "Netlify"
    return headers.get("server")[:40] if headers.get("server") else None


def _is_waf_challenge(status_code: int, text: str, headers: httpx.Headers) -> bool:
    if headers.get("cf-mitigated", "").lower() == "challenge":
        return True
    if status_code in (403, 429, 503):
        return True
    low = text[:12_000].lower()
    return any(sig in low for sig in WAF_CHALLENGE_SIGNATURES)


HTML_PARSE_LIMIT = 2_000_000


def _visible_word_count(html_text: str) -> int:
    soup = BeautifulSoup(html_text[:HTML_PARSE_LIMIT], "html.parser")
    for junk in soup(["script", "style", "noscript", "svg"]):
        junk.decompose()
    return len(re.findall(r"\b\w+\b", soup.get_text(" ", strip=True)))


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
    for bot in AI_CRAWLERS + ["Googlebot"]:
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


def extract_jsonld_with_validation(soup: BeautifulSoup) -> tuple[list[str], int, list[dict[str, str]]]:
    """Extract Schema.org types, JSON syntax error count, and missing required rich-result fields."""
    types: set[str] = set()
    errors = 0
    issues: list[dict[str, str]] = []
    seen_issues: set[tuple[str, str]] = set()

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            raw_t = node.get("@type")
            node_types: list[str] = []
            if isinstance(raw_t, str) and raw_t.strip():
                node_types = [raw_t.strip()]
            elif isinstance(raw_t, list):
                node_types = [str(x).strip() for x in raw_t if isinstance(x, str) and x.strip()]
            for t in node_types:
                types.add(t)
                if t in SCHEMA_REQUIRED_FIELDS:
                    for field_group in SCHEMA_REQUIRED_FIELDS[t]:
                        if not any(node.get(f) for f in field_group):
                            missing_label = " or ".join(field_group)
                            key = (t, missing_label)
                            if key not in seen_issues and len(issues) < 12:
                                seen_issues.add(key)
                                issues.append({
                                    "schemaType": t,
                                    "missingField": missing_label,
                                    "impact": "Reduces rich-result & AI entity-graph extraction reliability.",
                                })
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

    return sorted(types), errors, issues


def extract_jsonld_types(soup: BeautifulSoup) -> tuple[list[str], int]:
    """Backwards-compatible wrapper returning (schema_types, schema_errors)."""
    types, errors, _ = extract_jsonld_with_validation(soup)
    return types, errors


def assess_csr_risk(raw_html: str, soup: BeautifulSoup, word_count: int) -> tuple[str, float]:
    """Detect JS-only SPA shells that appear blank to non-rendering AI crawlers."""
    html_len = max(1, len(raw_html))
    clean_text = re.sub(r"\s+", " ", soup.get_text(" ", strip=True))
    ratio = round((len(clean_text) / html_len) * 100.0, 2)

    spa_empty_shell = bool(
        re.search(r'<div\s+id=["\'](?:root|app|__next)["\'][^>]*>\s*</div>', raw_html, re.I)
    )
    js_only_hint = bool(
        re.search(r"enable javascript to run this app|you need to enable javascript", raw_html, re.I)
    )

    if word_count < 60 or js_only_hint or (spa_empty_shell and word_count < 150):
        return "high", ratio
    if word_count < 220 or (ratio < 1.5 and word_count < 400):
        return "medium", ratio
    return "low", ratio


def compute_aeo_citability(
    soup: BeautifulSoup,
    visible_text: str,
    word_count: int,
    csr_risk: str,
    has_freshness: bool,
) -> dict[str, Any]:
    """Score Answer-Engine Optimization (AEO) citability 0-100 for a single page."""
    score = 0
    # 1. Server-rendered substance (0-25)
    if word_count >= 450 and csr_risk == "low":
        score += 25
    elif word_count >= 250 and csr_risk == "low":
        score += 18
    elif word_count >= 120:
        score += 10
    else:
        score += 2

    # 2. Direct-answer lead clarity (0-20): concise declarative paragraph 40-360 chars
    direct_lead = False
    container = soup.find(["main", "article"]) or soup
    for p in container.find_all("p", limit=8):
        txt = re.sub(r"\s+", " ", p.get_text(" ", strip=True)).strip()
        if 45 <= len(txt) <= 380 and not txt.lower().startswith(("cookie", "we use cookies", "sign up")):
            direct_lead = True
            break
    if direct_lead:
        score += 20

    # 3. Question / Structured Heading Hierarchy (0-20)
    h1s = soup.find_all("h1")
    h2s = soup.find_all("h2")
    h3s = soup.find_all("h3")
    qa_headings = sum(
        1
        for h in (h2s + h3s)
        if re.search(r"(\?$|^(what|how|why|when|where|who|which|can|does|is|compare|vs\b))", h.get_text(" ", strip=True), re.I)
    )
    if len(h1s) == 1 and len(h2s) >= 2:
        score += 12
    elif len(h1s) >= 1:
        score += 6
    if qa_headings >= 2:
        score += 8
    elif qa_headings == 1 or len(h3s) >= 2:
        score += 4

    # 4. Factual / Quantitative / Structured Density (0-20)
    stat_matches = len(re.findall(r"(?:\$\d|\d+(?:\.\d+)?%|\b\d{1,3}(?:,\d{3})+\b|\b\d+[xX]\b|\b\d+\s*(?:ms|sec|min|days|hours|users|companies|sites)\b)", visible_text[:25_000]))
    lists_tables = len(soup.find_all(["ul", "ol", "table", "dl"]))
    if stat_matches >= 5:
        score += 10
    elif stat_matches >= 2:
        score += 6
    if lists_tables >= 3:
        score += 10
    elif lists_tables >= 1:
        score += 5

    # 5. E-E-A-T Freshness & Attribution (0-15)
    has_author = bool(
        soup.find("meta", attrs={"name": re.compile(r"^author$", re.I)})
        or soup.find(attrs={"rel": "author"})
        or re.search(r'"author"\s*:', str(soup)[:200_000])
    )
    if has_freshness:
        score += 8
    if has_author or soup.find(["main", "article"]):
        score += 7

    return {
        "aeoCitabilityScore": min(100, score),
        "hasDirectAnswerLead": direct_lead,
        "qaHeadingCount": qa_headings,
        "quantitativeFactCount": stat_matches,
        "hasAuthorSignal": has_author,
    }


def discover_candidate_links(
    soup: BeautifulSoup,
    base_url: str,
    domain: str,
    max_pages: int,
    sitemap_urls: list[str] | None = None,
) -> list[tuple[str, str]]:
    """Find up to max_pages high-signal internal links combining nav links + sitemap URLs."""
    if max_pages <= 0:
        return []
    canon_dom = domain[4:] if domain.startswith("www.") else domain
    buckets: dict[str, list[tuple[str, str]]] = {}
    fallback_pages: list[tuple[str, str]] = []
    seen_urls: set[str] = set()

    def consider(abs_url: str) -> None:
        p = urlparse(abs_url)
        h = p.netloc.lower()
        h_canon = h[4:] if h.startswith("www.") else h
        if h_canon != canon_dom or p.scheme not in ("http", "https"):
            return
        if re.search(r"\.(pdf|png|jpe?g|gif|svg|webp|zip|xml|json|css|js|ico|woff2?)$", p.path, re.I):
            return
        clean_url = f"{p.scheme}://{p.netloc}{p.path.rstrip('/') or '/'}"
        if clean_url in seen_urls or p.path in ("", "/"):
            return
        for cat_label, cat_key, pattern in KEY_PAGE_PATTERNS:
            if pattern.match(p.path):
                bucket = buckets.setdefault(cat_key, [])
                if len(bucket) < 3:
                    seen_urls.add(clean_url)
                    bucket.append((cat_label, clean_url))
                return
        # Shallow high-value content fallback (depth <= 2)
        depth = len([seg for seg in p.path.split("/") if seg])
        if depth <= 2 and len(fallback_pages) < max_pages:
            seen_urls.add(clean_url)
            fallback_pages.append(("Content", clean_url))

    for a in soup.find_all("a", href=True):
        href = str(a["href"]).strip()
        if not href or href.startswith(("#", "mailto:", "tel:", "javascript:")):
            continue
        consider(urljoin(base_url, href))

    for sm_u in (sitemap_urls or [])[:150]:
        consider(sm_u)

    found: list[tuple[str, str]] = []
    cat_order = [ck for _, ck, _ in KEY_PAGE_PATTERNS if ck in buckets]
    for idx in range(3):
        for ck in cat_order:
            if idx < len(buckets[ck]):
                found.append(buckets[ck][idx])
                if len(found) >= max_pages:
                    return found
    for item in fallback_pages:
        if len(found) >= max_pages:
            break
        found.append(item)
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
    """Extract real Q&A pairs from <details><summary> blocks (zero invented text)."""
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


async def simulate_ai_crawlers(
    *,
    client: httpx.AsyncClient,
    target_url: str,
    baseline_status: int | None,
    baseline_words: int,
    baseline_bytes: int = 0,
    baseline_waf_blocked: bool,
    robots_policy: dict[str, str],
    timeout_secs: float,
) -> tuple[dict[str, dict[str, Any]], dict[str, Any]]:
    """Send live HTTP requests impersonating 6 major AI crawlers and detect WAF/cloaking discrepancies."""

    async def probe_bot(bot_name: str, ua: str) -> tuple[str, dict[str, Any]]:
        r_policy = robots_policy.get(bot_name, "unspecified")
        t0 = time.perf_counter()
        try:
            resp = await client.get(
                target_url,
                headers={
                    "User-Agent": ua,
                    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                    "Accept-Language": "en-US,en;q=0.9",
                },
                timeout=min(10.0, timeout_secs),
                follow_redirects=True,
            )
            ms = int((time.perf_counter() - t0) * 1000)
            body = resp.text[:HTML_PARSE_LIMIT]
            words = _visible_word_count(body) if resp.status_code == 200 else 0
            ratio = round(words / max(1, baseline_words), 2) if (baseline_words > 0 and resp.status_code == 200) else 0.0
            byte_ratio = round(len(resp.text) / max(1, baseline_bytes), 2) if (baseline_bytes > 0 and resp.status_code == 200) else 1.0
            xr = resp.headers.get("x-robots-tag") or ""
            waf_hit = _is_waf_challenge(resp.status_code, body, resp.headers)
            edge = _detect_edge_provider(resp.headers)
            header_blocks = any(tok in xr.lower() for tok in ("noindex", "noai", "noimageai"))

            if r_policy == "blocked":
                verdict = "robots_txt_blocked"
            elif header_blocks:
                verdict = "header_noai_blocked"
            elif waf_hit or resp.status_code >= 400:
                if baseline_waf_blocked or (baseline_status is not None and baseline_status >= 400):
                    verdict = "edge_waf_all_non_browser"
                else:
                    verdict = "silent_waf_block"
            elif baseline_words >= 120 and ratio < 0.45 and byte_ratio < 0.85:
                verdict = "cloaked_or_truncated"
            else:
                verdict = "accessible_verified"

            return bot_name, {
                "robotsTxtPolicy": r_policy,
                "httpStatus": resp.status_code,
                "contentBytes": len(resp.text),
                "visibleWordCount": words,
                "wordRatioVsBaseline": ratio,
                "xRobotsTag": xr or None,
                "wafChallengeDetected": waf_hit,
                "edgeProvider": edge,
                "responseTimeMs": ms,
                "effectiveVerdict": verdict,
            }
        except httpx.HTTPError as exc:
            return bot_name, {
                "robotsTxtPolicy": r_policy,
                "httpStatus": None,
                "contentBytes": 0,
                "visibleWordCount": 0,
                "wordRatioVsBaseline": 0.0,
                "xRobotsTag": None,
                "wafChallengeDetected": False,
                "edgeProvider": None,
                "responseTimeMs": int((time.perf_counter() - t0) * 1000),
                "effectiveVerdict": "network_error",
                "error": type(exc).__name__,
            }

    results = await asyncio.gather(*(probe_bot(b, ua) for b, ua in LIVE_SIMULATED_BOTS.items()))
    matrix = dict(results)

    verified = [b for b, r in matrix.items() if r["effectiveVerdict"] == "accessible_verified"]
    silent_waf = [b for b, r in matrix.items() if r["effectiveVerdict"] == "silent_waf_block"]
    edge_all = [b for b, r in matrix.items() if r["effectiveVerdict"] == "edge_waf_all_non_browser"]
    cloaked = [b for b, r in matrix.items() if r["effectiveVerdict"] == "cloaked_or_truncated"]
    header_blk = [b for b, r in matrix.items() if r["effectiveVerdict"] == "header_noai_blocked"]
    edge_providers = [r["edgeProvider"] for r in matrix.values() if r.get("edgeProvider")]

    mismatch = bool(silent_waf or cloaked or header_blk or (edge_all and any(robots_policy.get(b) != "blocked" for b in edge_all)))
    summary = {
        "botsTested": len(matrix),
        "verifiedAccessibleCount": len(verified),
        "verifiedAccessibleBots": verified,
        "silentWafBlockedBots": silent_waf,
        "edgeWafAllNonBrowserBots": edge_all,
        "cloakedOrTruncatedBots": cloaked,
        "headerBlockedBots": header_blk,
        "edgeProvider": edge_providers[0] if edge_providers else None,
        "robotsVsLiveMismatch": mismatch,
    }
    return matrix, summary


def synthesize_waf_patch(
    domain: str,
    edge_provider: str | None,
    blocked_bots: list[str],
) -> str | None:
    """Synthesize a ready-to-deploy Cloudflare WAF / CDN allowlist rule when live edge blocking is detected."""
    if not blocked_bots:
        return None
    bot_expr = " or ".join(f'(http.user_agent contains "{b}")' for b in sorted(set(blocked_bots)))
    provider_note = edge_provider or "CDN/WAF"
    return (
        f"# {provider_note} AI Search Crawler Allowlist Rule for {domain}\n"
        f"# Detected live HTTP block/challenge on: {', '.join(sorted(set(blocked_bots)))}\n"
        "# Cloudflare Dashboard -> Security -> WAF -> Custom Rules -> Create Rule -> Action: Skip\n"
        "# Recommended: combine with Cloudflare Verified Bot check (`cf.client.bot`) to block spoofed UAs.\n\n"
        f"(cf.client.bot and ({bot_expr}))\n\n"
        "# Skip components: Managed Rules, Super Bot Fight Mode, Rate Limiting (keep DDoS active).\n"
    )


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
    live_bot_summary: dict[str, Any],
    sitemap_url: str | None,
    score: int,
    grade: str,
    subscores: dict[str, int],
    csr_risk: str,
    site_avg_aeo: float,
    recommendations: list[dict[str, str]],
) -> dict[str, Any]:
    """Generate ready-to-deploy /llms.txt, robots.txt patch, JSON-LD, Cloudflare WAF rule, and executive report."""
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
        llms_lines.extend(
            ["", "## Machine-Readable Indexes", f"- [XML Sitemap]({sitemap_url}): Complete crawlable URL index."]
        )
    generated_llms_txt = "\n".join(llms_lines) + "\n"

    robots_lines = [
        "# Recommended AI Search Crawler Rules (add to /robots.txt)",
        "# Explicitly enables AI search & citation crawlers while shielding private paths.",
    ]
    for bot in ("OAI-SearchBot", "PerplexityBot", "Claude-SearchBot", "GPTBot", "ClaudeBot", "Google-Extended"):
        st = ai_crawlers.get(bot, "unspecified")
        note = " # currently blocked in robots.txt" if st == "blocked" else ""
        robots_lines.extend([
            f"User-agent: {bot}{note}",
            "Allow: /",
            "Disallow: /admin/",
            "Disallow: /api/internal/",
            "",
        ])
    robots_lines.append(f"Sitemap: {sitemap_url or f'https://{domain}/sitemap.xml'}")
    generated_robots_patch = "\n".join(robots_lines) + "\n"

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
        graph.append({
            "@type": "FAQPage",
            "mainEntity": [
                {
                    "@type": "Question",
                    "name": q,
                    "acceptedAnswer": {"@type": "Answer", "text": a},
                }
                for q, a in faq_pairs
            ],
        })
    generated_json_ld = {"@context": "https://schema.org", "@graph": graph}

    waf_targets = list(
        set(live_bot_summary.get("silentWafBlockedBots", []))
        | set(live_bot_summary.get("edgeWafAllNonBrowserBots", []))
    )
    generated_waf_patch = synthesize_waf_patch(
        domain, live_bot_summary.get("edgeProvider"), waf_targets
    )

    blocked_list = [b for b, st in ai_crawlers.items() if st == "blocked"]
    rep = [
        f"# GEO & AI Search Readiness Audit (v3.0) — {brand_name} (`{domain}`)",
        "",
        f"- **Overall GEO Score**: **{score}/100 ({grade})** · **Site-Wide AEO Citability Avg**: **{site_avg_aeo}/100**",
        f"- **Pillar Breakdown**: Live AI Crawler Access `{subscores['aiCrawler']}/25` · `/llms.txt` `{subscores['llmsTxt']}/25` · Structured Data `{subscores['structuredData']}/25` · Citation & AEO `{subscores['citation']}/25`",
        f"- **Live AI Bot HTTP Verification**: `{live_bot_summary.get('verifiedAccessibleCount', 0)}/{live_bot_summary.get('botsTested', 0)}` bots verified HTTP 200 · Robots-vs-Live Mismatch: `{live_bot_summary.get('robotsVsLiveMismatch', False)}` · Edge/CDN: `{live_bot_summary.get('edgeProvider') or 'Direct/Unknown'}`",
        f"- **JS-Shell / CSR Risk**: `{csr_risk.upper()}` · **Blocked in robots.txt**: {', '.join(blocked_list) if blocked_list else 'None'}",
        f"- **Pages Audited**: {1 + len(discovered_pages)} page(s) ({len(by_cat)} key section groups discovered)",
        "",
        "## Prioritized Action Plan",
    ]
    if recommendations:
        for idx, rec in enumerate(recommendations, start=1):
            rep.append(f"{idx}. **[{rec['severity'].upper()} · {rec['category']}]** {rec['action']}")
    else:
        rep.append("All core GEO, live AI-bot HTTP access, and AEO citability checks passed with no high-priority gaps.")
    rep.extend([
        "",
        "## Ready-to-Deploy Engineering Assets Included",
        "- `generatedLlmsTxt`: Save to `/llms.txt` at your domain root (populated from real crawled subpages).",
        "- `generatedRobotsTxtPatch`: Merge into `/robots.txt` to enable core AI search crawlers.",
        "- `generatedJsonLd`: Embed inside `<script type=\"application/ld+json\">` on your homepage.",
    ])
    if generated_waf_patch:
        rep.append("- `generatedWafPatch`: Ready-to-paste Cloudflare WAF Skip Rule to eliminate edge 403/429 bot blocking.")

    return {
        "generatedLlmsTxt": generated_llms_txt,
        "generatedRobotsTxtPatch": generated_robots_patch,
        "generatedJsonLd": generated_json_ld,
        "generatedWafPatch": generated_waf_patch,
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
    client: httpx.AsyncClient, url: str, timeout_secs: float, headers: dict[str, str] | None = None
) -> httpx.Response | None:
    try:
        return await client.get(url, headers=headers, timeout=timeout_secs, follow_redirects=True)
    except httpx.HTTPError:
        return None


async def _audit_subpage(
    client: httpx.AsyncClient,
    category: str,
    url: str,
    timeout_secs: float,
    homepage_desc: str | None = None,
) -> dict[str, Any]:
    """Deeply audit a discovered internal subpage for AEO citability, CSR risk, canonical, and Schema validity."""
    resp = await _safe_get(client, url, min(8.0, timeout_secs))
    if resp is None:
        return {
            "category": category,
            "url": url,
            "httpStatus": None,
            "title": None,
            "description": None,
            "wordCount": 0,
            "csrRiskLevel": "unknown",
            "aeoCitabilityScore": 0,
            "schemaTypes": [],
            "schemaIssuesCount": 0,
            "canonicalMatchesSelf": False,
            "xRobotsBlocked": False,
        }
    title = None
    desc = None
    word_count = 0
    csr_risk = "unknown"
    aeo_score = 0
    schema_types: list[str] = []
    schema_issues_cnt = 0
    canon_match = False
    xr = resp.headers.get("x-robots-tag") or ""
    xr_blocked = any(t in xr.lower() for t in ("noindex", "noai"))

    if resp.status_code == 200:
        raw_sub = resp.text[:250_000]
        sub_soup = BeautifulSoup(raw_sub, "html.parser")
        t_tag = sub_soup.find("title")
        if t_tag:
            title = t_tag.get_text(" ", strip=True)[:120]
        m_tag = sub_soup.find("meta", attrs={"name": re.compile(r"^description$", re.I)})
        raw_meta = str(m_tag["content"]).strip()[:200] if (m_tag and m_tag.get("content")) else None
        mr_tag = sub_soup.find("meta", attrs={"name": re.compile(r"^robots$", re.I)})
        if mr_tag and mr_tag.get("content"):
            if any(t in str(mr_tag["content"]).lower() for t in ("noindex", "noai")):
                xr_blocked = True

        canon_tag = sub_soup.find(
            "link",
            attrs={"rel": lambda r: r and "canonical" in (r if isinstance(r, list) else [r])},
        )
        if canon_tag and canon_tag.get("href"):
            c_href = str(canon_tag["href"]).strip().rstrip("/")
            canon_match = c_href.endswith(urlparse(str(resp.url)).path.rstrip("/") or "/")

        schema_types, s_errs, s_issues = extract_jsonld_with_validation(sub_soup)
        schema_issues_cnt = s_errs + len(s_issues)

        has_fresh = bool(
            sub_soup.find("time")
            or sub_soup.find("meta", attrs={"property": re.compile(r"^article:(modified|published)_time$", re.I)})
            or ("dateModified" in raw_sub[:150_000])
        )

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

        for junk in sub_soup(["script", "style", "noscript", "svg"]):
            junk.decompose()
        vis = sub_soup.get_text(" ", strip=True)
        word_count = len(re.findall(r"\b\w+\b", vis))
        csr_risk, _ = assess_csr_risk(raw_sub, sub_soup, word_count)
        aeo_info = compute_aeo_citability(sub_soup, vis, word_count, csr_risk, has_fresh)
        aeo_score = aeo_info["aeoCitabilityScore"]

    return {
        "category": category,
        "url": str(resp.url),
        "httpStatus": resp.status_code,
        "title": title,
        "description": desc,
        "wordCount": word_count,
        "csrRiskLevel": csr_risk,
        "aeoCitabilityScore": aeo_score,
        "schemaTypes": schema_types,
        "schemaIssuesCount": schema_issues_cnt,
        "canonicalMatchesSelf": canon_match,
        "xRobotsBlocked": xr_blocked,
    }


async def _check_broken_internal_links(
    client: httpx.AsyncClient,
    soup: BeautifulSoup,
    base_url: str,
    domain: str,
    already_checked: set[str],
    timeout_secs: float,
    limit: int = 10,
) -> list[dict[str, Any]]:
    """Spot-check up to `limit` unique internal links for 404/5xx errors hurting crawler budget."""
    canon_dom = domain[4:] if domain.startswith("www.") else domain
    targets: list[str] = []
    seen = set(already_checked)
    for a in soup.find_all("a", href=True):
        href = str(a["href"]).strip()
        if not href or href.startswith(("#", "mailto:", "tel:", "javascript:")):
            continue
        abs_u = urljoin(base_url, href)
        p = urlparse(abs_u)
        h = p.netloc.lower()
        h_canon = h[4:] if h.startswith("www.") else h
        if h_canon != canon_dom or p.scheme not in ("http", "https"):
            continue
        clean = f"{p.scheme}://{p.netloc}{p.path.rstrip('/') or '/'}"
        if clean not in seen and p.path not in ("", "/"):
            seen.add(clean)
            targets.append(clean)
            if len(targets) >= limit:
                break

    async def probe(u: str) -> dict[str, Any] | None:
        try:
            r = await client.head(u, timeout=min(5.0, timeout_secs), follow_redirects=True)
            if r.status_code == 405:
                r = await client.get(u, timeout=min(5.0, timeout_secs), follow_redirects=True)
            if r.status_code >= 400 and r.status_code not in (401, 403, 429):
                return {"url": u, "httpStatus": r.status_code}
        except httpx.HTTPError:
            return None
        return None

    res = await asyncio.gather(*(probe(u) for u in targets))
    return [item for item in res if item is not None]


def _make_error_record(
    raw_url: str,
    domain: str,
    error_code: str,
    audited_at: str,
    *,
    final_url: str | None = None,
    http_status: int | None = None,
    response_time_ms: int | None = None,
    has_robots: bool = False,
    ai_crawlers: dict[str, str] | None = None,
    has_llms_txt: bool = False,
    live_bot_matrix: dict[str, Any] | None = None,
    live_bot_summary: dict[str, Any] | None = None,
    generated_waf_patch: str | None = None,
    role: str = "primary",
) -> dict[str, Any]:
    return {
        "inputUrl": raw_url,
        "finalUrl": final_url,
        "domain": domain,
        "role": role,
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
        "siteAvgAeoCitability": 0.0,
        "pagesAuditedCount": 0,
        "siteSchemaCoveragePct": 0.0,
        "csrRiskLevel": "unknown",
        "textToHtmlRatio": 0.0,
        "hasRobotsTxt": has_robots,
        "aiCrawlers": ai_crawlers or {},
        "blockedAiCrawlers": [b for b, st in (ai_crawlers or {}).items() if st == "blocked"],
        "liveAiBotMatrix": live_bot_matrix or {},
        "liveAiBotSummary": live_bot_summary or {},
        "hasLlmsTxt": has_llms_txt,
        "llmsTxtValid": False,
        "llmsTxtLinkCount": 0,
        "llmsTxtApproxTokens": 0,
        "hasLlmsFullTxt": False,
        "schemaTypes": [],
        "schemaErrors": 0,
        "schemaValidationIssues": [],
        "hasSitemap": False,
        "sitemapUrl": None,
        "sitemapEntryCount": 0,
        "discoveredKeyPages": [],
        "brokenInternalLinks": [],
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
        "generatedWafPatch": generated_waf_patch,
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
    test_live_ai_bots: bool = True,
    check_broken_links: bool = True,
    check_sitemap: bool = True,
    check_llms_full: bool = True,
    timeout_secs: float = 12.0,
    role: str = "primary",
) -> dict[str, Any]:
    audited_at = utc_now_iso()
    target_url, origin, domain, _ = normalize_url(raw_url)
    if not target_url:
        return _make_error_record(raw_url, raw_url.strip(), "INVALID_URL", audited_at, role=role)

    if not await is_public_host(domain):
        return _make_error_record(raw_url, domain, "SSRF_BLOCKED", audited_at, role=role)

    t0 = time.perf_counter()
    home_task = _safe_get(
        client,
        target_url,
        timeout_secs,
        headers={
            "User-Agent": CHROME_BASELINE_UA,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9",
        },
    )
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

    # Parse robots.txt & llms.txt early so even WAF-blocked error rows get free diagnostics
    has_robots = False
    ai_crawlers_full: dict[str, str] = {bot: "unspecified" for bot in AI_CRAWLERS + ["Googlebot"]}
    sitemaps: list[str] = []
    if (
        robots_resp is not None
        and robots_resp.status_code == 200
        and not _looks_like_html(robots_resp.text, robots_resp.headers.get("content-type", ""))
    ):
        has_robots = True
        ai_crawlers_full, sitemaps = parse_robots_txt(robots_resp.text)
    ai_crawlers = {bot: ai_crawlers_full.get(bot, "unspecified") for bot in AI_CRAWLERS}

    llms_info = analyze_llms_txt(
        llms_resp.text if (llms_resp is not None and llms_resp.status_code == 200) else None,
        llms_resp.headers.get("content-type", "") if llms_resp is not None else "",
    )

    if home_resp is None or home_resp.status_code >= 400:
        if home_resp is None:
            err_code = "UNREACHABLE_OR_TIMEOUT"
            live_mat: dict[str, Any] = {}
            live_sum: dict[str, Any] = {}
            waf_patch = None
        elif home_resp.status_code in (403, 429, 503):
            err_code = f"WAF_BLOCKED_HTTP_{home_resp.status_code}"
            live_mat, live_sum = (
                await simulate_ai_crawlers(
                    client=client,
                    target_url=str(home_resp.url),
                    baseline_status=home_resp.status_code,
                    baseline_words=0,
                    baseline_waf_blocked=True,
                    robots_policy=ai_crawlers_full,
                    timeout_secs=timeout_secs,
                )
                if test_live_ai_bots
                else ({}, {})
            )
            waf_targets = list(
                set(live_sum.get("silentWafBlockedBots", []))
                | set(live_sum.get("edgeWafAllNonBrowserBots", []))
            )
            waf_patch = synthesize_waf_patch(domain, live_sum.get("edgeProvider"), waf_targets)
        else:
            err_code = f"HTTP_{home_resp.status_code}"
            live_mat, live_sum, waf_patch = {}, {}, None

        return _make_error_record(
            raw_url,
            domain,
            err_code,
            audited_at,
            final_url=str(home_resp.url) if home_resp is not None else None,
            http_status=home_resp.status_code if home_resp is not None else None,
            response_time_ms=elapsed_ms,
            has_robots=has_robots,
            ai_crawlers=ai_crawlers,
            has_llms_txt=llms_info["exists"],
            live_bot_matrix=live_mat,
            live_bot_summary=live_sum,
            generated_waf_patch=waf_patch,
            role=role,
        )

    final_url = str(home_resp.url)
    has_https = final_url.startswith("https://")
    has_hsts = "strict-transport-security" in {k.lower() for k in home_resp.headers.keys()}
    x_robots = home_resp.headers.get("x-robots-tag")
    blocked_bots = [b for b, st in ai_crawlers.items() if st == "blocked"]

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

    raw_html = home_resp.text[:HTML_PARSE_LIMIT]
    baseline_waf_blocked = _is_waf_challenge(home_resp.status_code, raw_html, home_resp.headers)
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

    schema_types, schema_errors, schema_issues = extract_jsonld_with_validation(soup)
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

    # Fetch sitemap + live AI-bot simulation concurrently BEFORE selecting subpages so sitemap URLs enrich discovery
    sitemap_url_cand = sitemaps[0] if sitemaps else f"{origin}/sitemap.xml"
    sm_coro = (
        _safe_get(client, sitemap_url_cand, min(7.0, timeout_secs))
        if check_sitemap
        else asyncio.sleep(0, result=None)
    )

    # Compute homepage visible text on a clone/after link extraction
    links_soup = BeautifulSoup(raw_html, "html.parser")
    for junk in soup(["script", "style", "noscript", "svg"]):
        junk.decompose()
    visible_text = soup.get_text(" ", strip=True)
    word_count = len(re.findall(r"\b\w+\b", visible_text))
    csr_risk, text_to_html_ratio = assess_csr_risk(raw_html, soup, word_count)
    home_aeo = compute_aeo_citability(soup, visible_text, word_count, csr_risk, has_freshness)

    bot_sim_coro = (
        simulate_ai_crawlers(
            client=client,
            target_url=final_url,
            baseline_status=home_resp.status_code,
            baseline_words=word_count,
            baseline_bytes=len(home_resp.text),
            baseline_waf_blocked=baseline_waf_blocked,
            robots_policy=ai_crawlers_full,
            timeout_secs=timeout_secs,
        )
        if test_live_ai_bots
        else asyncio.sleep(0, result=({}, {}))
    )

    sm_resp, (live_bot_matrix, live_bot_summary) = await asyncio.gather(sm_coro, bot_sim_coro)

    has_sitemap = False
    sitemap_url: str | None = sitemaps[0] if sitemaps else None
    sitemap_entry_count = 0
    sitemap_locs: list[str] = []
    if sm_resp is not None and sm_resp.status_code == 200:
        sm_text = sm_resp.text[:500_000]
        body_head = sm_text.lstrip()[:400].lower()
        if "<urlset" in body_head or "<sitemapindex" in body_head or "<?xml" in body_head:
            has_sitemap = True
            sitemap_url = str(sm_resp.url)
            sitemap_locs = re.findall(r"<loc>\s*(https?://[^<\s]+)\s*</loc>", sm_text, re.I)
            sitemap_entry_count = len(sitemap_locs)

    candidate_links = (
        discover_candidate_links(links_soup, final_url, domain, max_discovery_pages, sitemap_urls=sitemap_locs)
        if max_discovery_pages > 0
        else []
    )

    sub_coros = [_audit_subpage(client, cat, u, timeout_secs, homepage_desc=meta_desc) for cat, u in candidate_links]
    already_checked = {final_url.rstrip("/")} | {u.rstrip("/") for _, u in candidate_links}
    broken_coro = (
        _check_broken_internal_links(client, links_soup, final_url, domain, already_checked, timeout_secs)
        if check_broken_links
        else asyncio.sleep(0, result=[])
    )
    sub_results_and_broken = await asyncio.gather(*sub_coros, broken_coro)
    discovered_pages: list[dict[str, Any]] = list(sub_results_and_broken[:-1])
    broken_internal_links: list[dict[str, Any]] = list(sub_results_and_broken[-1])

    # Site-wide multi-page rollups
    live_subpages = [p for p in discovered_pages if p.get("httpStatus") == 200]
    pages_audited_count = 1 + len(live_subpages)
    all_aeo_scores = [home_aeo["aeoCitabilityScore"]] + [p["aeoCitabilityScore"] for p in live_subpages]
    site_avg_aeo = round(sum(all_aeo_scores) / max(1, len(all_aeo_scores)), 1)
    pages_with_schema = (1 if schema_types else 0) + sum(1 for p in live_subpages if p.get("schemaTypes"))
    site_schema_coverage_pct = round((pages_with_schema / max(1, pages_audited_count)) * 100.0, 1)

    # --- Deterministic v3.0 Scoring (0-100 across 4 x 25-point pillars, incorporating Live AI-Bot HTTP Verification) ---
    recs: list[dict[str, str]] = []

    p1 = 0
    if has_robots:
        p1 += 4
    else:
        recs.append({"severity": "medium", "category": "ai_crawlers", "action": "Publish /robots.txt declaring AI crawler rules and Sitemap location (see generatedRobotsTxtPatch)."})

    core_blocked = [b for b in CORE_SEARCH_AI_BOTS if ai_crawlers.get(b) == "blocked"]
    if len(core_blocked) == 0:
        p1 += 8
    elif len(core_blocked) <= 2:
        p1 += 4
        recs.append({"severity": "high", "category": "ai_crawlers", "action": f"Unblock core AI search crawlers in /robots.txt: {', '.join(sorted(core_blocked))}."})
    else:
        recs.append({"severity": "high", "category": "ai_crawlers", "action": f"Multiple core AI crawlers are blocked in /robots.txt ({', '.join(sorted(core_blocked))}), preventing AI search indexing."})

    # Live HTTP verification score (0-9 pts) — catches silent Cloudflare/WAF blocks!
    if test_live_ai_bots and live_bot_summary:
        silent_blk = live_bot_summary.get("silentWafBlockedBots", [])
        cloaked_blk = live_bot_summary.get("cloakedOrTruncatedBots", [])
        edge_all = live_bot_summary.get("edgeWafAllNonBrowserBots", [])
        verified_cnt = live_bot_summary.get("verifiedAccessibleCount", 0)
        if not silent_blk and not cloaked_blk and not edge_all and verified_cnt >= 5:
            p1 += 9
        elif verified_cnt >= 3 and not silent_blk:
            p1 += 6
        elif verified_cnt >= 1:
            p1 += 3
        if silent_blk:
            recs.append({
                "severity": "critical",
                "category": "live_waf_block",
                "action": f"SILENT WAF BLOCK DETECTED: robots.txt permits crawling, yet live HTTP requests for {', '.join(silent_blk)} were blocked/challenged at edge ({live_bot_summary.get('edgeProvider') or 'WAF'}). Apply generatedWafPatch immediately.",
            })
        elif edge_all:
            recs.append({
                "severity": "high",
                "category": "live_waf_block",
                "action": f"Edge WAF challenge ({live_bot_summary.get('edgeProvider') or 'WAF'}) blocks non-browser requests for {', '.join(edge_all)}. Verify official AI bot IPs are allowlisted (see generatedWafPatch).",
            })
        if cloaked_blk:
            recs.append({
                "severity": "high",
                "category": "live_waf_block",
                "action": f"Content truncation/cloaking detected for {', '.join(cloaked_blk)} (<45% visible words vs Chrome baseline).",
            })
    else:
        p1 += 9 if len(core_blocked) == 0 else 4

    noindex_flag = any("noindex" in (v or "").lower() or "noai" in (v or "").lower() for v in (meta_robots, x_robots))
    if not noindex_flag:
        p1 += 4
    else:
        recs.append({"severity": "high", "category": "ai_crawlers", "action": "Remove restrictive noindex/noai directives from meta robots or X-Robots-Tag headers."})
    p1 = min(25, p1)

    p2 = 0
    if llms_info["exists"]:
        p2 += 12
        if llms_info["valid"]:
            p2 += 8
        else:
            recs.append({"severity": "medium", "category": "llms_txt", "action": "Format /llms.txt with H1 title, blockquote summary, H2 sections, and curated Markdown links (see generatedLlmsTxt)."})
    else:
        recs.append({"severity": "high", "category": "llms_txt", "action": "Deploy /llms.txt at the domain root so AI agents index pricing, docs, and core pages (ready-to-deploy file provided in generatedLlmsTxt)."})
    if has_llms_full:
        p2 += 5
    elif llms_info["exists"]:
        recs.append({"severity": "low", "category": "llms_txt", "action": "Add /llms-full.txt with consolidated plain-Markdown docs for single-shot RAG retrieval."})

    p3 = 0
    high_val_found = [t for t in schema_types if t in HIGH_VALUE_SCHEMA_TYPES]
    if schema_types and schema_errors == 0 and len(schema_issues) == 0:
        p3 += 8 + min(5, len(high_val_found) * 2)
    elif schema_types and schema_errors == 0:
        p3 += 7 + min(3, len(high_val_found))
        recs.append({"severity": "medium", "category": "structured_data", "action": f"Complete {len(schema_issues)} missing required Schema.org property(s) ({', '.join(f'{i['schemaType']}.{i['missingField']}' for i in schema_issues[:3])})."})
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

    if broken_internal_links:
        recs.append({
            "severity": "medium",
            "category": "site_health",
            "action": f"Fix {len(broken_internal_links)} broken internal link(s) detected on homepage (e.g. {broken_internal_links[0]['url']} -> HTTP {broken_internal_links[0]['httpStatus']}).",
        })

    # Sort recommendations by severity: critical > high > medium > low
    sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    recs.sort(key=lambda r: sev_order.get(r["severity"], 9))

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
            live_bot_summary=live_bot_summary,
            sitemap_url=sitemap_url,
            score=total_score,
            grade=grade,
            subscores={"aiCrawler": p1, "llmsTxt": p2, "structuredData": p3, "citation": p4},
            csr_risk=csr_risk,
            site_avg_aeo=site_avg_aeo,
            recommendations=recs,
        )
        if generate_fix_pack
        else {
            "generatedLlmsTxt": None,
            "generatedRobotsTxtPatch": None,
            "generatedJsonLd": None,
            "generatedWafPatch": None,
            "executiveAuditMarkdown": None,
        }
    )

    return {
        "inputUrl": raw_url,
        "finalUrl": final_url,
        "domain": domain,
        "role": role,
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
        "siteAvgAeoCitability": site_avg_aeo,
        "pagesAuditedCount": pages_audited_count,
        "siteSchemaCoveragePct": site_schema_coverage_pct,
        "csrRiskLevel": csr_risk,
        "textToHtmlRatio": text_to_html_ratio,
        "hasRobotsTxt": has_robots,
        "aiCrawlers": ai_crawlers,
        "blockedAiCrawlers": blocked_bots,
        "liveAiBotMatrix": live_bot_matrix,
        "liveAiBotSummary": live_bot_summary,
        "hasLlmsTxt": llms_info["exists"],
        "llmsTxtValid": llms_info["valid"],
        "llmsTxtLinkCount": llms_info["linkCount"],
        "llmsTxtApproxTokens": llms_info["approxTokens"],
        "hasLlmsFullTxt": has_llms_full,
        "schemaTypes": schema_types,
        "schemaErrors": schema_errors,
        "schemaValidationIssues": schema_issues,
        "hasSitemap": has_sitemap,
        "sitemapUrl": sitemap_url,
        "sitemapEntryCount": sitemap_entry_count,
        "discoveredKeyPages": discovered_pages,
        "brokenInternalLinks": broken_internal_links,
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


def build_competitor_gap_analysis(records: list[dict[str, Any]]) -> dict[str, Any]:
    """Build head-to-head competitor gap benchmark ranking all reachable domains."""
    ok_recs = sorted(
        [r for r in records if r.get("status") == "ok"],
        key=lambda x: (x.get("geoReadinessScore", 0), x.get("siteAvgAeoCitability", 0)),
        reverse=True,
    )
    if not ok_recs:
        return {"leader": None, "rankings": []}

    leader = ok_recs[0]
    rankings = []
    for idx, r in enumerate(ok_recs, start=1):
        deltas = {
            "aiCrawler": r["aiCrawlerAccessScore"] - leader["aiCrawlerAccessScore"],
            "llmsTxt": r["llmsTxtScore"] - leader["llmsTxtScore"],
            "structuredData": r["structuredDataScore"] - leader["structuredDataScore"],
            "citation": r["citationContentScore"] - leader["citationContentScore"],
        }
        fastest_moves = [
            rec["action"] for rec in r.get("recommendations", [])[:3]
        ]
        rankings.append({
            "rank": idx,
            "domain": r["domain"],
            "role": r.get("role", "primary"),
            "geoReadinessScore": r["geoReadinessScore"],
            "grade": r["grade"],
            "siteAvgAeoCitability": r.get("siteAvgAeoCitability", 0.0),
            "gapToLeader": r["geoReadinessScore"] - leader["geoReadinessScore"],
            "pillarDeltasVsLeader": deltas,
            "liveBotsVerified": f"{r.get('liveAiBotSummary', {}).get('verifiedAccessibleCount', 0)}/{r.get('liveAiBotSummary', {}).get('botsTested', 0)}",
            "robotsVsLiveMismatch": bool(r.get("liveAiBotSummary", {}).get("robotsVsLiveMismatch")),
            "fastestMovesToOvertake": fastest_moves,
        })

    return {
        "leader": {
            "domain": leader["domain"],
            "geoReadinessScore": leader["geoReadinessScore"],
            "grade": leader["grade"],
        },
        "rankings": rankings,
    }


def build_benchmark_summary(records: list[dict[str, Any]]) -> str:
    ok_recs = sorted(
        [r for r in records if r.get("status") == "ok"],
        key=lambda x: x.get("geoReadinessScore", 0),
        reverse=True,
    )
    err_recs = [r for r in records if r.get("status") != "ok"]
    if not ok_recs:
        return "# GEO v3.0 Benchmark Summary\n\nNo reachable websites were audited in this run.\n"

    avg_score = round(sum(r["geoReadinessScore"] for r in ok_recs) / len(ok_recs), 1)
    avg_aeo = round(sum(r.get("siteAvgAeoCitability", 0) for r in ok_recs) / len(ok_recs), 1)
    llms_pct = round((sum(1 for r in ok_recs if r["hasLlmsTxt"]) / len(ok_recs)) * 100.0, 1)
    schema_pct = round((sum(1 for r in ok_recs if r["schemaTypes"]) / len(ok_recs)) * 100.0, 1)
    mismatch_cnt = sum(1 for r in records if (r.get("liveAiBotSummary") or {}).get("robotsVsLiveMismatch"))

    lines = [
        "# GEO & AI Search Readiness (v3.0) — Cross-Site Benchmark Report",
        "",
        "## Fleet Overview",
        f"- **Websites Audited (Billable)**: `{len(ok_recs)}` (`{len(err_recs)}` unreachable/WAF-blocked skipped at `$0.00`)",
        f"- **Average GEO Score**: `{avg_score}/100` · **Average Site-Wide AEO Citability**: `{avg_aeo}/100`",
        f"- **`/llms.txt` Adoption**: `{llms_pct}%` · **JSON-LD Adoption**: `{schema_pct}%`",
        f"- **Robots.txt vs Live AI-Bot Discrepancies Caught**: `{mismatch_cnt}`",
        "",
        "## Head-to-Head Ranking",
        "| Rank | Domain | Role | GEO Score | Grade | AEO Avg | Live Bots | Pages | `/llms.txt` | CSR Risk | Top Priority Action |",
        "|---:|---|---|---:|---|---:|---|---:|---|---|---|",
    ]
    for rank, r in enumerate(ok_recs, start=1):
        top_act = r["recommendations"][0]["action"] if r.get("recommendations") else "All core checks passed"
        llms_str = "Valid" if r["llmsTxtValid"] else ("Invalid" if r["hasLlmsTxt"] else "Missing")
        lb = r.get("liveAiBotSummary") or {}
        lb_str = f"{lb.get('verifiedAccessibleCount', 0)}/{lb.get('botsTested', 0)}" + (" ⚠️" if lb.get("robotsVsLiveMismatch") else "")
        lines.append(
            f"| {rank} | `{r['domain']}` | {r.get('role', 'primary')} | **{r['geoReadinessScore']}** | {r['grade']} | "
            f"{r.get('siteAvgAeoCitability', 0)} | {lb_str} | {r.get('pagesAuditedCount', 1)} | {llms_str} | "
            f"{r['csrRiskLevel']} | {top_act} |"
        )
    if err_recs:
        lines.extend(["", "## Unreachable / WAF-Blocked Targets ($0 Charged)"])
        for er in err_recs:
            edge = (er.get("liveAiBotSummary") or {}).get("edgeProvider")
            extra = f" (Edge: {edge}; WAF allowlist patch included)" if er.get("generatedWafPatch") else ""
            lines.append(f"- `{er['inputUrl']}` — `{er['errorCode']}`{extra}")
    lines.extend([
        "",
        "_Deliverables saved in Key-Value Store: `GEO_CLIENT_REPORT` (white-label print-to-PDF HTML), `GEO_FIX_PACK` (ready `/llms.txt` + `robots.txt` + JSON-LD + WAF rules), and `GEO_BENCHMARK_SUMMARY`._",
    ])
    return "\n".join(lines) + "\n"
