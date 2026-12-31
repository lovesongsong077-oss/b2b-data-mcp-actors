from __future__ import annotations

import asyncio
import datetime
import ipaddress
import json
import re
import urllib.parse
from dataclasses import dataclass
from typing import Any

import dns.asyncresolver
import dns.exception
import dns.resolver
import httpx
from bs4 import BeautifulSoup

DEFAULT_TARGETS = ["apify.com", "linear.app", "stripe.com"]
MAX_HTML_BYTES = 1_500_000  # Cap per-page read at 1.5 MB to keep RAM < 128 MB

EMAIL_REGEX = re.compile(
    r"\b[A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,24}\b"
)
STRICT_EMAIL_SYNTAX = re.compile(
    r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}$"
)
DOMAIN_SYNTAX = re.compile(
    r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$"
)

BOGUS_EMAIL_EXTENSIONS = (
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".avif",
    ".css", ".js", ".mjs", ".map", ".woff", ".woff2", ".ttf", ".ico",
)
BOGUS_EMAIL_DOMAINS = {
    "example.com", "example.org", "example.net", "yourdomain.com",
    "domain.com", "email.com", "company.com", "sentry.io",
    "sentry.wixpress.com", "sentry-next.wixpress.com", "wixpress.com",
}

DISPOSABLE_DOMAINS = {
    "mailinator.com", "guerrillamail.com", "tempmail.com", "temp-mail.org",
    "10minutemail.com", "yopmail.com", "trashmail.com", "sharklasers.com",
    "getnada.com", "maildrop.cc", "dispostable.com", "fakeinbox.com",
    "throwawaymail.com", "mohmal.com", "burnermail.io", "guerrillamailblock.com",
}

ROLE_PREFIXES = {
    "admin", "billing", "careers", "compliance", "contact", "dev",
    "engineering", "finance", "hello", "help", "hr", "info", "jobs",
    "legal", "marketing", "media", "noreply", "no-reply", "office",
    "ops", "partners", "press", "privacy", "sales", "security", "support",
    "team", "webmaster",
}

CONTACT_PATH_HINT = re.compile(
    r"(?:^|/)(?:contact|contact-us|about|about-us|company|legal|privacy|security|impressum|imprint|support)(?:/|$|\?)",
    re.IGNORECASE,
)

SOCIAL_PATTERNS: dict[str, re.Pattern[str]] = {
    "linkedin": re.compile(r"^https?://(?:www\.)?linkedin\.com/(?:company|in|school)/[A-Za-z0-9_%-]+", re.I),
    "github": re.compile(r"^https?://(?:www\.)?github\.com/[A-Za-z0-9_.-]+/?$", re.I),
    "x": re.compile(r"^https?://(?:www\.)?(?:x\.com|twitter\.com)/[A-Za-z0-9_]{1,30}/?$", re.I),
    "youtube": re.compile(r"^https?://(?:www\.)?youtube\.com/(?:@[A-Za-z0-9_.-]+|channel/[A-Za-z0-9_-]+|c/[A-Za-z0-9_-]+)", re.I),
    "discord": re.compile(r"^https?://(?:www\.)?(?:discord\.gg|discord\.com/invite)/[A-Za-z0-9_-]+", re.I),
    "instagram": re.compile(r"^https?://(?:www\.)?instagram\.com/[A-Za-z0-9_.]{1,30}/?$", re.I),
    "facebook": re.compile(r"^https?://(?:www\.)?facebook\.com/[A-Za-z0-9.]{2,60}/?$", re.I),
}

SOCIAL_EXCLUDE_SLUGS = {"share", "intent", "sharer", "home", "login", "signup", "explore", "privacy", "terms"}

DNS_TXT_SAAS_PATTERNS: list[tuple[str, str]] = [
    ("google-site-verification=", "Google Search Console"),
    ("atlassian-domain-verification=", "Atlassian Cloud"),
    ("stripe-verification=", "Stripe"),
    ("apple-domain-verification=", "Apple Business"),
    ("facebook-domain-verification=", "Meta Business"),
    ("hubspot-developer-verification=", "HubSpot"),
    ("docusign=", "DocuSign"),
    ("slack-domain-verification=", "Slack"),
    ("openai-domain-verification=", "OpenAI Enterprise"),
    ("anthropic-domain-verification=", "Anthropic Enterprise"),
    ("notion-domain-verification=", "Notion"),
    ("miro-verification=", "Miro"),
    ("zoom-domain-verification=", "Zoom"),
    ("MS=ms", "Microsoft 365"),
    ("v=spf1", "_SPF_MARKER_"),
]

HTML_TECH_SIGNATURES: list[tuple[str, re.Pattern[str]]] = [
    ("Shopify", re.compile(r"cdn\.shopify\.com|Shopify\.theme|shopify-payment-button", re.I)),
    ("WooCommerce", re.compile(r"woocommerce|wc-blocks|wp-content/plugins/woocommerce", re.I)),
    ("WordPress", re.compile(r"wp-content/|wp-includes/|content=[\"']WordPress", re.I)),
    ("Webflow", re.compile(r"data-wf-site|webflow\.com|assets\.website-files\.com", re.I)),
    ("Framer", re.compile(r"framerusercontent\.com|content=[\"']Framer", re.I)),
    ("Next.js", re.compile(r"/_next/static/|__NEXT_DATA__", re.I)),
    ("Nuxt", re.compile(r"/_nuxt/|__NUXT__", re.I)),
    ("Stripe", re.compile(r"js\.stripe\.com|hooks\.stripe\.com", re.I)),
    ("Paddle", re.compile(r"cdn\.paddle\.com|Paddle\.Setup", re.I)),
    ("HubSpot", re.compile(r"js\.hs-scripts\.com|js\.hsforms\.net|hbspt\.forms", re.I)),
    ("Intercom", re.compile(r"widget\.intercom\.io|intercomSettings", re.I)),
    ("Zendesk", re.compile(r"static\.zdassets\.com|zE\(", re.I)),
    ("Segment", re.compile(r"cdn\.segment\.com/analytics\.js", re.I)),
    ("Google Tag Manager", re.compile(r"googletagmanager\.com/gtm\.js", re.I)),
    ("Google Analytics 4", re.compile(r"googletagmanager\.com/gtag/js|G-[A-Z0-9]{8,12}", re.I)),
    ("PostHog", re.compile(r"app\.posthog\.com|us\.i\.posthog\.com|posthog\.init", re.I)),
    ("Hotjar", re.compile(r"static\.hotjar\.com", re.I)),
    ("Sentry", re.compile(r"browser\.sentry-cdn\.com|sentry\.io", re.I)),
    ("Clerk", re.compile(r"clerk\.browser\.js|\.clerk\.accounts\.dev", re.I)),
]


@dataclass
class NormalizedTarget:
    raw: str
    domain: str
    is_email_input: bool
    email_syntax_valid: bool | None
    email_role_based: bool | None
    invalid_reason: str | None = None


def normalize_target(raw_input: str) -> NormalizedTarget:
    raw = (raw_input or "").strip()
    if not raw:
        return NormalizedTarget(
            raw=raw_input or "",
            domain="",
            is_email_input=False,
            email_syntax_valid=None,
            email_role_based=None,
            invalid_reason="Empty target string",
        )

    # Check if email address
    if "@" in raw and "://" not in raw and "/" not in raw:
        syntax_ok = bool(STRICT_EMAIL_SYNTAX.match(raw))
        parts = raw.rsplit("@", 1)
        local_part = parts[0].lower().strip()
        host = parts[1].lower().strip().rstrip(".")
        try:
            host_ascii = host.encode("idna").decode("ascii")
        except UnicodeError:
            host_ascii = host
        role_based = local_part.split("+", 1)[0] in ROLE_PREFIXES
        if not syntax_ok or not DOMAIN_SYNTAX.match(host_ascii):
            return NormalizedTarget(
                raw=raw,
                domain=host_ascii,
                is_email_input=True,
                email_syntax_valid=False,
                email_role_based=role_based,
                invalid_reason="Malformed email or domain syntax",
            )
        return NormalizedTarget(
            raw=raw,
            domain=host_ascii,
            is_email_input=True,
            email_syntax_valid=True,
            email_role_based=role_based,
        )

    candidate = raw
    if "://" not in candidate:
        candidate = "https://" + candidate
    try:
        parsed = urllib.parse.urlsplit(candidate)
    except ValueError:
        return NormalizedTarget(
            raw=raw,
            domain="",
            is_email_input=False,
            email_syntax_valid=None,
            email_role_based=None,
            invalid_reason="Malformed URL",
        )

    host = (parsed.hostname or "").lower().strip().rstrip(".")
    if host.startswith("www.") and host.count(".") >= 2:
        host = host[4:]

    if not host:
        return NormalizedTarget(
            raw=raw,
            domain="",
            is_email_input=False,
            email_syntax_valid=None,
            email_role_based=None,
            invalid_reason="Missing hostname",
        )

    # Reject raw IP literals to prevent SSRF scanning of private/public IPs
    try:
        ipaddress.ip_address(host)
        return NormalizedTarget(
            raw=raw,
            domain=host,
            is_email_input=False,
            email_syntax_valid=None,
            email_role_based=None,
            invalid_reason="IP literals are not supported; provide a domain name",
        )
    except ValueError:
        pass

    try:
        host_ascii = host.encode("idna").decode("ascii")
    except UnicodeError:
        return NormalizedTarget(
            raw=raw,
            domain=host,
            is_email_input=False,
            email_syntax_valid=None,
            email_role_based=None,
            invalid_reason="Invalid IDN domain encoding",
        )

    if not DOMAIN_SYNTAX.match(host_ascii):
        return NormalizedTarget(
            raw=raw,
            domain=host_ascii,
            is_email_input=False,
            email_syntax_valid=None,
            email_role_based=None,
            invalid_reason="Invalid domain syntax",
        )

    return NormalizedTarget(
        raw=raw,
        domain=host_ascii,
        is_email_input=False,
        email_syntax_valid=None,
        email_role_based=None,
    )


def classify_email_provider(mx_hosts: list[str], spf_record: str | None) -> str:
    joined = " ".join(mx_hosts).lower() + " " + (spf_record or "").lower()
    if not mx_hosts:
        return "None"
    if any(k in joined for k in ("google.com", "googlemail.com", "aspmx.l.google.com")):
        return "Google Workspace"
    if any(k in joined for k in ("protection.outlook.com", "mail.eo.outlook.com", "spf.protection.outlook.com")):
        return "Microsoft 365"
    if "protonmail.ch" in joined or "proton.me" in joined:
        return "ProtonMail"
    if "zoho.com" in joined or "zoho.eu" in joined:
        return "Zoho Mail"
    if "mimecast.com" in joined:
        return "Mimecast"
    if "pphosted.com" in joined or "proofpoint" in joined:
        return "Proofpoint"
    if "messagingengine.com" in joined or "fastmail.com" in joined:
        return "Fastmail"
    if "route" in joined and "cloudflare.net" in joined:
        return "Cloudflare Email Routing"
    if "amazonses.com" in joined or "awsapps.com" in joined:
        return "Amazon SES / WorkMail"
    if "yahoodns.net" in joined:
        return "Yahoo Business"
    return "Custom / Self-Hosted"


def parse_spf_strictness(spf: str | None) -> str:
    if not spf:
        return "missing"
    s = spf.lower()
    if "-all" in s:
        return "hardfail"
    if "~all" in s:
        return "softfail"
    if "?all" in s:
        return "neutral"
    if "+all" in s:
        return "allow"
    return "neutral"


def parse_dmarc_policy(dmarc: str | None) -> str:
    if not dmarc:
        return "missing"
    m = re.search(r"(?:^|;\s*)p\s*=\s*([a-zA-Z]+)", dmarc)
    if not m:
        return "none"
    val = m.group(1).lower()
    return val if val in {"reject", "quarantine", "none"} else "none"


def compute_deliverability_score(
    *,
    has_mx: bool,
    is_disposable: bool,
    has_spf: bool,
    spf_strictness: str,
    has_dmarc: bool,
    dmarc_policy: str,
    has_public_ip: bool,
    https_ok: bool,
) -> tuple[int, str]:
    if is_disposable or not has_mx:
        score = 10 if (has_public_ip and not is_disposable) else 0
        return score, "undeliverable"

    score = 45  # Valid MX + non-disposable baseline
    if has_spf:
        score += 18 if spf_strictness in {"hardfail", "softfail"} else 10
    if has_dmarc:
        if dmarc_policy == "reject":
            score += 25
        elif dmarc_policy == "quarantine":
            score += 20
        else:
            score += 10
    if has_public_ip:
        score += 5
    if https_ok:
        score += 7

    score = min(100, max(0, score))
    if score >= 80:
        tier = "high"
    elif score >= 55:
        tier = "medium"
    else:
        tier = "low"
    return score, tier


def clean_extracted_emails(candidates: set[str], target_domain: str) -> list[str]:
    cleaned: set[str] = set()
    for raw in candidates:
        em = urllib.parse.unquote(raw).strip().strip(".,;:()[]<>\"'").lower()
        if not em or len(em) > 120:
            continue
        if any(em.endswith(ext) for ext in BOGUS_EMAIL_EXTENSIONS):
            continue
        if not STRICT_EMAIL_SYNTAX.match(em):
            continue
        local, dom = em.rsplit("@", 1)
        if dom in BOGUS_EMAIL_DOMAINS or dom in DISPOSABLE_DOMAINS:
            continue
        # Skip hex-like tracking/error IDs (e.g., 4f8a9c1b2e3d4f5a6b7c@...)
        if len(local) >= 24 and re.fullmatch(r"[0-9a-f]+", local):
            continue
        cleaned.add(em)

    def sort_key(e: str) -> tuple[int, str]:
        _, dom = e.rsplit("@", 1)
        same_dom = 0 if (dom == target_domain or dom.endswith("." + target_domain)) else 1
        return (same_dom, e)

    return sorted(cleaned, key=sort_key)[:25]


async def resolve_dns_profile(
    domain: str, resolver: dns.asyncresolver.Resolver
) -> dict[str, Any]:
    async def query_safe(qname: str, rtype: str) -> tuple[list[Any], str | None]:
        try:
            ans = await resolver.resolve(qname, rtype, lifetime=4.5)
            return list(ans), None
        except dns.resolver.NXDOMAIN:
            return [], "NXDOMAIN"
        except dns.resolver.NoAnswer:
            return [], None
        except dns.exception.DNSException as exc:
            return [], type(exc).__name__

    (a_recs, a_err), (aaaa_recs, _), (mx_recs, mx_err), (txt_recs, _), (dmarc_recs, _) = await asyncio.gather(
        query_safe(domain, "A"),
        query_safe(domain, "AAAA"),
        query_safe(domain, "MX"),
        query_safe(domain, "TXT"),
        query_safe(f"_dmarc.{domain}", "TXT"),
    )

    if a_err == "NXDOMAIN" and mx_err == "NXDOMAIN":
        return {"nxdomain": True}

    ips: list[str] = [str(r) for r in a_recs] + [str(r) for r in aaaa_recs]
    public_ips: list[str] = []
    has_private_ip = False
    for ip_str in ips:
        try:
            ip_obj = ipaddress.ip_address(ip_str)
            if ip_obj.is_global:
                public_ips.append(ip_str)
            else:
                has_private_ip = True
        except ValueError:
            pass

    mx_pairs: list[tuple[int, str]] = []
    for r in mx_recs:
        exch = str(r.exchange).rstrip(".").lower()
        if exch and exch != ".":
            mx_pairs.append((int(r.preference), exch))
    mx_pairs.sort(key=lambda x: (x[0], x[1]))
    mx_formatted = [f"{pref} {host}" for pref, host in mx_pairs]
    mx_hosts = [host for _, host in mx_pairs]

    txt_strings: list[str] = []
    for r in txt_recs:
        joined = "".join(
            part.decode("utf-8", errors="ignore") if isinstance(part, bytes) else str(part)
            for part in getattr(r, "strings", [str(r)])
        )
        txt_strings.append(joined.strip('"'))

    spf_record = next((t for t in txt_strings if t.lower().startswith("v=spf1")), None)

    dns_saas: set[str] = set()
    for t in txt_strings:
        t_low = t.lower()
        for prefix, label in DNS_TXT_SAAS_PATTERNS:
            if label != "_SPF_MARKER_" and prefix.lower() in t_low:
                dns_saas.add(label)

    dmarc_strings: list[str] = []
    for r in dmarc_recs:
        joined = "".join(
            part.decode("utf-8", errors="ignore") if isinstance(part, bytes) else str(part)
            for part in getattr(r, "strings", [str(r)])
        )
        dmarc_strings.append(joined.strip('"'))
    dmarc_record = next((t for t in dmarc_strings if "v=dmarc1" in t.lower()), None)

    return {
        "nxdomain": False,
        "public_ips": public_ips,
        "has_private_ip": has_private_ip,
        "mx_formatted": mx_formatted,
        "mx_hosts": mx_hosts,
        "spf_record": spf_record,
        "dmarc_record": dmarc_record,
        "dns_saas": sorted(dns_saas),
    }


def detect_headers_tech(headers: httpx.Headers) -> set[str]:
    tech: set[str] = set()
    server = (headers.get("server") or "").lower()
    powered = (headers.get("x-powered-by") or "").lower()
    if "cloudflare" in server or headers.get("cf-ray"):
        tech.add("Cloudflare")
    if "vercel" in server or headers.get("x-vercel-id"):
        tech.add("Vercel")
    if "netlify" in server or headers.get("x-nf-request-id"):
        tech.add("Netlify")
    if "amazons3" in server or headers.get("x-amz-cf-id"):
        tech.add("AWS CloudFront")
    if "nginx" in server:
        tech.add("Nginx")
    if "shopify" in server or headers.get("x-shopify-stage") or headers.get("x-shopid"):
        tech.add("Shopify")
    if "nextjs" in powered or headers.get("x-nextjs-cache"):
        tech.add("Next.js")
    if "wp engine" in powered or headers.get("x- pingback") or headers.get("x-powered-by", "").lower().startswith("wp"):
        tech.add("WordPress")
    if "express" in powered:
        tech.add("Express")
    return tech


def parse_html_signals(
    html: str, base_url: str, domain: str
) -> tuple[str | None, set[str], set[str], dict[str, str], set[str], list[str]]:
    emails: set[str] = set(EMAIL_REGEX.findall(html))
    phones: set[str] = set()
    socials: dict[str, str] = {}
    tech: set[str] = set()
    contact_urls: list[str] = []
    company_name: str | None = None

    for label, pattern in HTML_TECH_SIGNATURES:
        if pattern.search(html):
            tech.add(label)

    soup = BeautifulSoup(html, "html.parser")

    # JSON-LD Organization metadata
    for script in soup.find_all("script", attrs={"type": re.compile(r"ld\+json", re.I)}):
        raw_json = script.string or script.get_text() or ""
        if not raw_json.strip():
            continue
        try:
            parsed = json.loads(raw_json)
            nodes = parsed if isinstance(parsed, list) else [parsed]
            for node in nodes:
                if isinstance(node, dict) and "@graph" in node and isinstance(node["@graph"], list):
                    nodes.extend(node["@graph"])
            for node in nodes:
                if not isinstance(node, dict):
                    continue
                ntype = str(node.get("@type") or "").lower()
                if any(k in ntype for k in ("organization", "corporation", "localbusiness", "website", "softwareapplication")):
                    if not company_name and isinstance(node.get("name"), str) and node["name"].strip():
                        company_name = node["name"].strip()[:120]
                    if isinstance(node.get("email"), str):
                        emails.add(node["email"].replace("mailto:", "").strip())
                    if isinstance(node.get("telephone"), str) and len(node["telephone"].strip()) >= 7:
                        phones.add(node["telephone"].strip()[:40])
                    same_as = node.get("sameAs")
                    if isinstance(same_as, list):
                        for link in same_as:
                            if isinstance(link, str):
                                _match_social(link, socials)
        except (json.JSONDecodeError, TypeError):
            pass

    if not company_name:
        og_site = soup.find("meta", attrs={"property": "og:site_name"})
        if og_site and og_site.get("content"):
            company_name = str(og_site["content"]).strip()[:120]
    if not company_name and soup.title and soup.title.string:
        raw_title = soup.title.string.strip()
        company_name = re.split(r"\s*[|\-–—:]\s*", raw_title)[0].strip()[:120] or raw_title[:120]

    seen_contact_paths: set[str] = set()
    for a in soup.find_all("a", href=True):
        href = str(a["href"]).strip()
        if not href:
            continue
        low = href.lower()
        if low.startswith("mailto:"):
            addr = href[7:].split("?", 1)[0].strip()
            if addr:
                emails.add(addr)
            continue
        if low.startswith("tel:"):
            tel = urllib.parse.unquote(href[4:].split("?", 1)[0]).strip()
            digits = re.sub(r"\D", "", tel)
            if 7 <= len(digits) <= 16:
                phones.add(tel[:40])
            continue

        full_url = urllib.parse.urljoin(base_url, href)
        _match_social(full_url, socials)

        try:
            u = urllib.parse.urlsplit(full_url)
        except ValueError:
            continue
        u_host = (u.hostname or "").lower()
        if (u_host == domain or u_host == f"www.{domain}") and CONTACT_PATH_HINT.search(u.path):
            clean_sub = urllib.parse.urlunsplit((u.scheme, u.netloc, u.path, "", ""))
            if clean_sub not in seen_contact_paths and clean_sub.rstrip("/") != base_url.rstrip("/"):
                seen_contact_paths.add(clean_sub)
                contact_urls.append(clean_sub)

    return company_name, emails, phones, socials, tech, contact_urls


def _match_social(url: str, socials: dict[str, str]) -> None:
    clean = url.split("?", 1)[0].split("#", 1)[0].rstrip("/")
    for platform, pat in SOCIAL_PATTERNS.items():
        if platform in socials:
            continue
        if pat.match(clean):
            last_seg = clean.rsplit("/", 1)[-1].lower()
            if last_seg not in SOCIAL_EXCLUDE_SLUGS:
                socials[platform] = clean


async def safe_fetch_text(
    client: httpx.AsyncClient, url: str, timeout_secs: float
) -> tuple[int | None, str | None, str, httpx.Headers | None, str | None]:
    try:
        async with client.stream("GET", url, timeout=timeout_secs, follow_redirects=True) as resp:
            final_url = str(resp.url)
            final_host = (resp.url.host or "").lower()
            # SSRF guard on redirect target
            try:
                ip_obj = ipaddress.ip_address(final_host)
                if not ip_obj.is_global:
                    return None, None, final_url, None, "Blocked redirect to non-public IP"
            except ValueError:
                if final_host in {"localhost", "metadata.google.internal"} or final_host.endswith(".local"):
                    return None, None, final_url, None, "Blocked redirect to local host"

            ctype = (resp.headers.get("content-type") or "").lower()
            if resp.status_code >= 400:
                return resp.status_code, None, final_url, resp.headers, f"HTTP {resp.status_code}"
            if "text/" not in ctype and "json" not in ctype and "xml" not in ctype and ctype != "":
                return resp.status_code, "", final_url, resp.headers, None

            chunks: list[bytes] = []
            read_bytes = 0
            async for chunk in resp.aiter_bytes():
                chunks.append(chunk)
                read_bytes += len(chunk)
                if read_bytes >= MAX_HTML_BYTES:
                    break
            body = b"".join(chunks).decode(resp.encoding or "utf-8", errors="ignore")
            return resp.status_code, body, final_url, resp.headers, None
    except httpx.TimeoutException:
        return None, None, url, None, "HTTP timeout"
    except httpx.HTTPError as exc:
        return None, None, url, None, f"HTTP error: {type(exc).__name__}"


async def audit_single_target(
    raw_target: str,
    *,
    client: httpx.AsyncClient,
    resolver: dns.asyncresolver.Resolver,
    max_contact_pages: int = 2,
    check_ai_readiness: bool = True,
    timeout_secs: float = 10.0,
) -> dict[str, Any]:
    now_iso = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    norm = normalize_target(raw_target)

    if norm.invalid_reason:
        return {
            "inputTarget": norm.raw,
            "domain": norm.domain,
            "status": "error",
            "billable": False,
            "companyName": None,
            "websiteUrl": None,
            "httpStatus": None,
            "emails": [],
            "phones": [],
            "socialLinks": {},
            "techStack": [],
            "dnsVerifiedSaas": [],
            "emailProvider": "None",
            "hasMx": False,
            "mxRecords": [],
            "hasSpf": False,
            "spfStrictness": "missing",
            "hasDmarc": False,
            "dmarcPolicy": "missing",
            "isDisposableDomain": norm.domain in DISPOSABLE_DOMAINS,
            "deliverabilityScore": 0,
            "deliverabilityTier": "undeliverable",
            "hasLlmsTxt": None,
            "inputEmailSyntaxValid": norm.email_syntax_valid,
            "inputEmailRoleBased": norm.email_role_based,
            "pagesInspected": 0,
            "errorCode": "INVALID_INPUT",
            "errorMessage": norm.invalid_reason,
            "auditedAt": now_iso,
        }

    domain = norm.domain
    is_disposable = domain in DISPOSABLE_DOMAINS
    dns_info = await resolve_dns_profile(domain, resolver)

    if dns_info.get("nxdomain"):
        return {
            "inputTarget": norm.raw,
            "domain": domain,
            "status": "error",
            "billable": False,
            "companyName": None,
            "websiteUrl": None,
            "httpStatus": None,
            "emails": [],
            "phones": [],
            "socialLinks": {},
            "techStack": [],
            "dnsVerifiedSaas": [],
            "emailProvider": "None",
            "hasMx": False,
            "mxRecords": [],
            "hasSpf": False,
            "spfStrictness": "missing",
            "hasDmarc": False,
            "dmarcPolicy": "missing",
            "isDisposableDomain": is_disposable,
            "deliverabilityScore": 0,
            "deliverabilityTier": "undeliverable",
            "hasLlmsTxt": None,
            "inputEmailSyntaxValid": norm.email_syntax_valid,
            "inputEmailRoleBased": norm.email_role_based,
            "pagesInspected": 0,
            "errorCode": "NXDOMAIN",
            "errorMessage": f"Domain '{domain}' does not exist in DNS (NXDOMAIN)",
            "auditedAt": now_iso,
        }

    if dns_info.get("has_private_ip") and not dns_info.get("public_ips"):
        return {
            "inputTarget": norm.raw,
            "domain": domain,
            "status": "error",
            "billable": False,
            "companyName": None,
            "websiteUrl": None,
            "httpStatus": None,
            "emails": [],
            "phones": [],
            "socialLinks": {},
            "techStack": [],
            "dnsVerifiedSaas": [],
            "emailProvider": "None",
            "hasMx": False,
            "mxRecords": [],
            "hasSpf": False,
            "spfStrictness": "missing",
            "hasDmarc": False,
            "dmarcPolicy": "missing",
            "isDisposableDomain": is_disposable,
            "deliverabilityScore": 0,
            "deliverabilityTier": "undeliverable",
            "hasLlmsTxt": None,
            "inputEmailSyntaxValid": norm.email_syntax_valid,
            "inputEmailRoleBased": norm.email_role_based,
            "pagesInspected": 0,
            "errorCode": "PRIVATE_NETWORK_BLOCKED",
            "errorMessage": "Domain resolves exclusively to non-public IP space",
            "auditedAt": now_iso,
        }

    has_mx = len(dns_info["mx_hosts"]) > 0
    spf_rec = dns_info["spf_record"]
    dmarc_rec = dns_info["dmarc_record"]
    spf_strict = parse_spf_strictness(spf_rec)
    dmarc_pol = parse_dmarc_policy(dmarc_rec)
    email_provider = classify_email_provider(dns_info["mx_hosts"], spf_rec)
    has_public_ip = len(dns_info["public_ips"]) > 0

    all_emails: set[str] = set()
    all_phones: set[str] = set()
    all_socials: dict[str, str] = {}
    all_tech: set[str] = set(dns_info["dns_saas"])
    if email_provider not in {"None", "Custom / Self-Hosted"}:
        all_tech.add(email_provider)

    company_name: str | None = None
    website_url: str | None = None
    http_status: int | None = None
    pages_inspected = 0
    web_err: str | None = None
    has_llms_txt: bool | None = None

    if has_public_ip:
        start_url = f"https://{domain}/"
        status_code, html, final_url, headers, err = await safe_fetch_text(client, start_url, timeout_secs)
        if status_code is None and err:
            # Fallback to HTTP only if HTTPS handshake/connect failed
            status_code, html, final_url, headers, err = await safe_fetch_text(
                client, f"http://{domain}/", timeout_secs
            )
        http_status = status_code
        if headers is not None:
            all_tech.update(detect_headers_tech(headers))

        if html is not None:
            pages_inspected += 1
            website_url = final_url
            c_name, ems, phs, socs, t_set, sub_urls = parse_html_signals(html, final_url, domain)
            company_name = c_name
            all_emails.update(ems)
            all_phones.update(phs)
            all_socials.update(socs)
            all_tech.update(t_set)

            # Inspect top contact/about subpages + optional /llms.txt in parallel
            tasks = []
            chosen_subs = sub_urls[:max_contact_pages]
            for sub in chosen_subs:
                tasks.append(safe_fetch_text(client, sub, timeout_secs))

            llms_task = None
            if check_ai_readiness:
                parsed_final = urllib.parse.urlsplit(final_url)
                llms_url = f"{parsed_final.scheme}://{parsed_final.netloc}/llms.txt"
                llms_task = safe_fetch_text(client, llms_url, min(6.0, timeout_secs))

            sub_results = await asyncio.gather(*tasks) if tasks else []
            for s_code, s_html, s_final, s_headers, _ in sub_results:
                if s_headers is not None:
                    all_tech.update(detect_headers_tech(s_headers))
                if s_html:
                    pages_inspected += 1
                    _, s_ems, s_phs, s_socs, s_tech, _ = parse_html_signals(s_html, s_final, domain)
                    all_emails.update(s_ems)
                    all_phones.update(s_phs)
                    for k, v in s_socs.items():
                        all_socials.setdefault(k, v)
                    all_tech.update(s_tech)

            if llms_task is not None:
                l_code, l_body, _, _, _ = await llms_task
                has_llms_txt = bool(
                    l_code == 200
                    and l_body
                    and len(l_body.strip()) >= 20
                    and "<html" not in l_body[:300].lower()
                )
        else:
            web_err = err
    else:
        web_err = "No public A/AAAA web record"

    https_ok = bool(website_url and website_url.startswith("https://") and http_status and http_status < 400)
    score, tier = compute_deliverability_score(
        has_mx=has_mx,
        is_disposable=is_disposable,
        has_spf=bool(spf_rec),
        spf_strictness=spf_strict,
        has_dmarc=bool(dmarc_rec),
        dmarc_policy=dmarc_pol,
        has_public_ip=has_public_ip,
        https_ok=https_ok,
    )

    if pages_inspected > 0:
        audit_status = "ok"
        billable = True
        err_code = None
        err_msg = None
    elif has_mx or bool(spf_rec) or bool(dmarc_rec) or bool(dns_info["dns_saas"]):
        audit_status = "dns_only"
        billable = True
        err_code = "WEB_UNREACHABLE_DNS_OK"
        err_msg = web_err or "Website unreachable, returned full DNS & email deliverability profile"
    else:
        audit_status = "error"
        billable = False
        err_code = "UNREACHABLE_NO_RECORDS"
        err_msg = web_err or "Neither active web server nor DNS mail records found"

    return {
        "inputTarget": norm.raw,
        "domain": domain,
        "status": audit_status,
        "billable": billable,
        "companyName": company_name,
        "websiteUrl": website_url,
        "httpStatus": http_status,
        "emails": clean_extracted_emails(all_emails, domain),
        "phones": sorted(all_phones)[:10],
        "socialLinks": dict(sorted(all_socials.items())),
        "techStack": sorted(all_tech),
        "dnsVerifiedSaas": dns_info["dns_saas"],
        "emailProvider": email_provider,
        "hasMx": has_mx,
        "mxRecords": dns_info["mx_formatted"],
        "hasSpf": bool(spf_rec),
        "spfStrictness": spf_strict,
        "hasDmarc": bool(dmarc_rec),
        "dmarcPolicy": dmarc_pol,
        "isDisposableDomain": is_disposable,
        "deliverabilityScore": score,
        "deliverabilityTier": tier,
        "hasLlmsTxt": has_llms_txt,
        "inputEmailSyntaxValid": norm.email_syntax_valid,
        "inputEmailRoleBased": norm.email_role_based,
        "pagesInspected": pages_inspected,
        "errorCode": err_code,
        "errorMessage": err_msg,
        "auditedAt": now_iso,
    }
