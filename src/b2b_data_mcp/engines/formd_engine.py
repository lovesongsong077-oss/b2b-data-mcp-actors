from __future__ import annotations

import asyncio
import ipaddress
import re
import time
import urllib.parse
import xml.etree.ElementTree as ET
from datetime import date, datetime, timedelta, timezone
from typing import Any

import dns.asyncresolver
import dns.exception
import httpx
from bs4 import BeautifulSoup

EFTS_SEARCH_URL = "https://efts.sec.gov/LATEST/search-index"
ARCHIVE_BASE_URL = "https://www.sec.gov/Archives/edgar/data"

ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")

POOLED_FUND_KEYWORDS = (
    "pooled investment",
    "hedge fund",
    "private equity fund",
    "venture capital fund",
    "other investment fund",
    "real estate investment trust",
    "reit",
)

REAL_ESTATE_INDUSTRIES = (
    "commercial",
    "residential",
    "construction",
    "reits and finance",
    "lodging and conventions",
    "other real estate",
)

REAL_ESTATE_NAME_RE = re.compile(
    r"(?:\b(?:investors|properties|realty|apartments|towers|plaza|multifamily|"
    r"self[- ]?storage|opportunity\s+zone|real\s+estate|housing|residences|"
    r"condo(?:minium)?s?|suites|estates|villas|hotel|resort|land\s+trust|"
    r"development\s+(?:lp|llc|partners)|street|avenue|boulevard|blvd|parkway|"
    r"drive|road|mortgage|loan\s+co|lending|reit)\b|^\d{2,5}\s+[a-z])",
    re.I,
)

SPV_HOLDING_NAME_RE = re.compile(
    r"\b(?:spv|special\s+purpose|acquisition\s+holdings?|holdco|holding\s+co|"
    r"co-?invest(?:ors|ment)?|feeder|master\s+fund|offshore\s+fund|"
    r"fund\s+(?:[ivxlcdm]+|\d{1,3})\b|capital\s+partners|ventures?\s+(?:[ivxlcdm]+|\d+|lp|llc)|"
    r"syndicate|series\s+\d+|note\s+series|credit\s+fund|income\s+fund|"
    r"opportunity\s+fund|growth\s+fund|partners(?:hip)?\s+(?:[ivxlcdm]+|\d+|lp)\b|"
    r"trust\s+(?:[ivxlcdm]+|\d+))\b",
    re.I,
)

OIL_GAS_NAME_RE = re.compile(
    r"\b(?:drilling|working\s+interest|royalty|mineral|well\s+#?\d+|oil\s*(?:&|and)\s*gas|petroleum)\b",
    re.I,
)

HIGH_SIGNAL_INDUSTRIES = (
    "technology",
    "computers",
    "telecommunications",
    "biotechnology",
    "health care",
    "pharmaceuticals",
    "retailing",
    "manufacturing",
    "industrial",
    "energy",
    "commercial",
)

STARTUP_TECH_INDUSTRIES = (
    "technology",
    "computers",
    "telecommunications",
    "biotechnology",
    "health care",
    "pharmaceuticals",
    "other technology",
)

SAFE_CONVERTIBLE_RE = re.compile(
    r"\b(?:safe|simple\s+agreement\s+for\s+future\s+equity|convertible|promissory\s+note|kiss|bridge)\b",
    re.I,
)

LEGAL_SUFFIX_RE = re.compile(
    r",?\s*\b(?:incorporated|inc\.?|corporation|corp\.?|company|co\.?|"
    r"limited\s+liability\s+company|l\.?l\.?c\.?|limited\s+partnership|l\.?p\.?|"
    r"limited|ltd\.?|p\.?b\.?c\.?|public\s+benefit\s+corp(?:oration)?|"
    r"holdings?|group|enterprises?|international|usa|us|u\.s\.a\.?|"
    r"global|partners?|ventures?|capital|management|advisors?|associates?)\b\.?$",
    re.I,
)

DOMAIN_NOISE_WORDS = (
    "technologies",
    "technology",
    "therapeutics",
    "biosciences",
    "pharmaceuticals",
    "diagnostics",
    "solutions",
    "systems",
    "software",
    "services",
    "laboratories",
    "labs",
    "studios",
    "medical",
    "health",
    "healthcare",
    "robotics",
    "analytics",
    "networks",
    "interactive",
    "digital",
    "industries",
    "manufacturing",
)

GENERIC_AMBIGUOUS_SLUGS = {
    "achieve", "advance", "alpha", "amplify", "apex", "atlas", "aurora",
    "balance", "beacon", "blue", "bridge", "bright", "capital", "catalyst",
    "clarity", "clear", "cloud", "compass", "connect", "core", "crown",
    "delta", "direct", "discover", "eagle", "edge", "element", "elevate",
    "elite", "energy", "first", "focus", "forge", "fusion", "future",
    "genesis", "global", "gold", "green", "grid", "growth", "harbor", "health",
    "horizon", "impact", "insight", "inspire", "interact", "launch", "legacy",
    "liberty", "link", "matrix", "meridian", "metro", "momentum", "mosaic",
    "national", "nexus", "next", "north", "nova", "oasis", "omega", "one",
    "open", "orbit", "origin", "pacific", "peak", "phoenix", "pioneer",
    "point", "prime", "pulse", "quantum", "quest", "red", "resolve", "ridge",
    "river", "rock", "scale", "shield", "signal", "silver", "smart", "solar",
    "spark", "spectrum", "spring", "star", "stone", "summit", "swift",
    "synergy", "terra", "titan", "trinity", "true", "trust", "union", "united",
    "unity", "urban", "vanguard", "vector", "velocity", "venture", "veritas",
    "vertex", "vision", "vista", "wave", "west", "zenith",
}

PARKED_DOMAIN_MARKERS = (
    "this domain is for sale",
    "domain is for sale",
    "buy this domain",
    "inquire about this domain",
    "domain may be for sale",
    "sedo domain parking",
    "hugedomains.com",
    "afternic",
    "dan.com",
    "godaddy.com/domainsearch",
    "parkingcrew",
    "bodis.com",
    "domainmarket.com",
    "is parked free, courtesy of",
)


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def resolve_date_range(
    *,
    days_back: int,
    start_date: str,
    end_date: str,
) -> tuple[str, str]:
    """Validate and resolve SEC EFTS query date window (YYYY-MM-DD)."""
    today = datetime.now(timezone.utc).date()

    end_clean = end_date.strip()
    if end_clean:
        if not ISO_DATE_RE.match(end_clean):
            raise ValueError(f"Invalid endDate '{end_clean}': expected YYYY-MM-DD format.")
        try:
            end_dt = date.fromisoformat(end_clean)
        except ValueError as exc:
            raise ValueError(f"Invalid calendar endDate '{end_clean}'.") from exc
    else:
        end_dt = today

    start_clean = start_date.strip()
    if start_clean:
        if not ISO_DATE_RE.match(start_clean):
            raise ValueError(f"Invalid startDate '{start_clean}': expected YYYY-MM-DD format.")
        try:
            start_dt = date.fromisoformat(start_clean)
        except ValueError as exc:
            raise ValueError(f"Invalid calendar startDate '{start_clean}'.") from exc
    else:
        start_dt = end_dt - timedelta(days=max(1, days_back))

    if start_dt > end_dt:
        raise ValueError(
            f"startDate ({start_dt.isoformat()}) cannot be later than endDate ({end_dt.isoformat()})."
        )

    return start_dt.isoformat(), end_dt.isoformat()


class RateLimiter:
    """Async spacing limiter keeping requests strictly below SEC fair-access cap (5 req/s)."""

    def __init__(self, rate_per_sec: float = 4.8) -> None:
        self._min_interval = 1.0 / max(0.5, rate_per_sec)
        self._lock = asyncio.Lock()
        self._last = 0.0

    async def wait(self) -> None:
        async with self._lock:
            now = time.monotonic()
            delta = now - self._last
            if delta < self._min_interval:
                await asyncio.sleep(self._min_interval - delta)
            self._last = time.monotonic()


def _text(elem: ET.Element | None, path: str, default: str = "") -> str:
    if elem is None:
        return default
    found = elem.find(path)
    if found is None or found.text is None:
        return default
    return found.text.strip()


def _bool_xml(elem: ET.Element | None, path: str) -> bool:
    return _text(elem, path).lower() in ("true", "1", "yes")


def _num(raw: str | None) -> float | None:
    if not raw:
        return None
    cleaned = raw.strip().replace(",", "")
    if cleaned.lower() in ("indefinite", "none", "n/a", ""):
        return None
    try:
        return round(float(cleaned), 2)
    except ValueError:
        return None


def _int(raw: str | None) -> int | None:
    val = _num(raw)
    return int(val) if val is not None else None


def classify_entity(
    *,
    entity_name: str,
    entity_type: str,
    industry_display: str,
    is_pooled_fund_xml: bool,
    securities_offered: list[str],
    is_more_than_one_year: bool,
    year_of_inc: str | None,
) -> tuple[str, bool]:
    """Classify issuer into operating startup vs passive investment/SPV/real-estate vehicle.

    Returns (classification, is_passive_spv_or_re).
    """
    ind_l = industry_display.lower()
    name_clean = entity_name.strip()
    sec_set = {s.lower() for s in securities_offered}

    if is_pooled_fund_xml or "pooled investment fund" in sec_set:
        return "pooled_fund", True

    if any(kw in ind_l for kw in POOLED_FUND_KEYWORDS):
        return "pooled_fund", True

    if "mineral property" in sec_set or "oil and gas" in ind_l or OIL_GAS_NAME_RE.search(name_clean):
        return "oil_gas_mineral", True

    if any(re_ind in ind_l for re_ind in REAL_ESTATE_INDUSTRIES):
        if (
            REAL_ESTATE_NAME_RE.search(name_clean)
            or "tenant-in-common" in sec_set
            or entity_type.lower() == "limited partnership"
        ):
            return "real_estate_syndication", True

    if SPV_HOLDING_NAME_RE.search(name_clean):
        return "spv_holding", True

    if is_more_than_one_year and entity_type.lower() in ("limited partnership", "limited liability company"):
        if re.search(r"\b(?:investors?|partners?|fund|holdings?|capital|credit|income)\b", name_clean, re.I):
            return "spv_holding", True

    # Distinguish high-growth operating startups from general operating companies
    inc_recent = bool(year_of_inc and year_of_inc.isdigit() and int(year_of_inc) >= 2018)
    is_tech_bio = any(t in ind_l for t in STARTUP_TECH_INDUSTRIES)
    is_equity_or_safe = bool({"equity", "safe / convertible"} & sec_set)

    if is_tech_bio or (inc_recent and is_equity_or_safe):
        return "operating_startup", False

    return "operating_company", False


def infer_round_stage(
    *,
    total_offering: float | None,
    total_sold: float | None,
    securities_offered: list[str],
    is_safe_or_convertible: bool,
    entity_classification: str,
) -> str:
    """Deterministic funding round / deal stage inference."""
    if entity_classification == "pooled_fund":
        return "Investment Fund"
    if entity_classification in ("real_estate_syndication", "oil_gas_mineral"):
        return "Real Asset / Syndication"
    if entity_classification == "spv_holding":
        return "SPV / Holding Offering"

    if is_safe_or_convertible:
        return "SAFE / Convertible Bridge"

    sec_l = {s.lower() for s in securities_offered}
    if sec_l == {"debt"}:
        return "Debt / Credit Facility"

    anchor = total_offering if (total_offering and total_offering > 0) else (total_sold or 0.0)
    if anchor <= 0:
        return "Undisclosed / Indefinite"
    if anchor < 1_500_000:
        return "Pre-Seed"
    if anchor < 6_000_000:
        return "Seed"
    if anchor < 20_000_000:
        return "Series A"
    if anchor < 75_000_000:
        return "Series B / Growth"
    return "Late Stage / Institutional"


def compute_lead_score_with_breakdown(record: dict[str, Any]) -> tuple[int, str, dict[str, int]]:
    """Compute transparent 0-100 B2B startup lead score, tier, and per-pillar breakdown."""
    classification = record.get("entityClassification") or "operating_company"
    operating_pts = 0
    if not record.get("isPooledInvestmentFund"):
        if classification == "operating_startup":
            operating_pts = 25
        elif classification == "operating_company":
            operating_pts = 20
        else:
            operating_pts = 5

    ind = (record.get("industryGroup") or "").lower()
    sector_pts = 0
    if any(k in ind for k in STARTUP_TECH_INDUSTRIES):
        sector_pts = 15
    elif any(k in ind for k in HIGH_SIGNAL_INDUSTRIES):
        sector_pts = 10

    sold = record.get("totalAmountSoldUsd") or 0.0
    offering = record.get("totalOfferingAmountUsd") or 0.0
    capital_pts = 0
    if sold >= 2_000_000:
        capital_pts = 20
    elif sold >= 500_000:
        capital_pts = 16
    elif sold > 0 or offering >= 500_000:
        capital_pts = 10
    elif offering > 0:
        capital_pts = 5

    exec_pts = 0
    if record.get("executives"):
        exec_pts += 10
    if record.get("phone"):
        exec_pts += 5

    freshness_pts = 0
    if not record.get("isAmendment"):
        freshness_pts += 5
    year_str = record.get("yearOfInc") or ""
    if year_str.isdigit() and int(year_str) >= 2020:
        freshness_pts += 5
    elif year_str.isdigit() and int(year_str) >= 2016:
        freshness_pts += 2

    domain_pts = 0
    dom_conf = record.get("domainConfidence") or "unverified"
    if dom_conf == "verified_high":
        domain_pts += 10
    elif dom_conf == "probable_medium":
        domain_pts += 6
    if record.get("hasMx"):
        domain_pts += 5

    breakdown = {
        "operatingCompany": operating_pts,
        "sectorSignal": sector_pts,
        "capitalSignal": capital_pts,
        "executiveSignal": exec_pts,
        "freshnessSignal": freshness_pts,
        "domainSignal": domain_pts,
    }
    total = min(100, max(0, sum(breakdown.values())))
    if total >= 78:
        tier = "A_HOT"
    elif total >= 58:
        tier = "B_WARM"
    else:
        tier = "C_MONITOR"
    return total, tier, breakdown


def _format_usd_short(amount: float | None) -> str:
    if amount is None or amount <= 0:
        return "Undisclosed"
    if amount >= 1_000_000_000:
        return f"${amount / 1_000_000_000:.2f}B"
    if amount >= 1_000_000:
        return f"${amount / 1_000_000:.2f}M"
    if amount >= 1_000:
        return f"${amount / 1_000:.0f}K"
    return f"${amount:,.0f}"


def build_outreach_angle(record: dict[str, Any]) -> str:
    """Synthesize a concise, strictly factual 1-line B2B trigger from parsed filing fields."""
    stage = record.get("roundStage") or "Private Offering"
    sold = record.get("totalAmountSoldUsd")
    offering = record.get("totalOfferingAmountUsd")
    amount_txt = (
        f"{_format_usd_short(sold)} raised"
        if (sold and sold > 0)
        else (f"{_format_usd_short(offering)} target offering" if (offering and offering > 0) else "new Form D filing")
    )
    loc = ", ".join(p for p in (record.get("city"), record.get("state")) if p) or "US"
    industry = record.get("industryGroup") or "Operating Company"
    filing_label = "amendment" if record.get("isAmendment") else "fresh notice"

    parts = [f"{stage} ({amount_txt}, {filing_label}) in {industry} · HQ: {loc}"]
    if record.get("resolvedDomain"):
        mx_note = (
            f" ({record.get('emailProvider')})"
            if record.get("emailProvider") and record.get("emailProvider") != "None"
            else ""
        )
        parts.append(f"Web: {record['resolvedDomain']}{mx_note}")
    return " | ".join(parts)


def build_search_urls(
    entity_name: str,
    primary_exec_name: str | None,
    city: str,
    state: str,
) -> tuple[str, str | None]:
    """Generate clean 1-click LinkedIn lookup URLs without scraping LinkedIn."""
    clean_co = _strip_legal_suffixes(entity_name) or entity_name
    co_q = urllib.parse.quote_plus(f'site:linkedin.com/company "{clean_co}"')
    company_li_url = f"https://www.google.com/search?q={co_q}"

    exec_li_url: str | None = None
    if primary_exec_name:
        loc_hint = f" {state}" if state else (f" {city}" if city else "")
        exec_q = urllib.parse.quote_plus(f'site:linkedin.com/in "{primary_exec_name}" "{clean_co}"{loc_hint}')
        exec_li_url = f"https://www.google.com/search?q={exec_q}"
    return company_li_url, exec_li_url


def _strip_legal_suffixes(entity_name: str) -> str:
    text = entity_name.strip()
    # Strip trailing parentheticals like "(DE)" or "(f/k/a ...)"
    text = re.sub(r"\s*\([^)]{1,60}\)\s*$", "", text).strip()
    for _ in range(3):
        updated = LEGAL_SUFFIX_RE.sub("", text).strip(" ,.-")
        if updated == text:
            break
        text = updated
    return text


def generate_domain_candidates(entity_name: str, industry_display: str) -> list[str]:
    """Generate up to 3 conservative domain candidates; returns [] for generic/ambiguous names."""
    brand = _strip_legal_suffixes(entity_name)
    if not brand or re.match(r"^\d", brand):
        return []

    tokens = re.findall(r"[a-z0-9]+", brand.lower())
    if not tokens or len(tokens) > 4:
        return []

    # Strip trailing descriptive words (e.g. "Siftsy Technologies" -> "siftsy")
    core_tokens = list(tokens)
    while len(core_tokens) > 1 and core_tokens[-1] in DOMAIN_NOISE_WORDS:
        core_tokens.pop()

    full_slug = "".join(tokens)
    core_slug = "".join(core_tokens)

    # Guard against short or overly generic single-word names that cause false matches
    if len(core_slug) < 4 or len(core_slug) > 28:
        return []
    if len(core_tokens) == 1 and core_slug in GENERIC_AMBIGUOUS_SLUGS:
        return []

    ind_l = industry_display.lower()
    is_software_tech = any(k in ind_l for k in ("technology", "computer", "telecommunications"))

    candidates: list[str] = []
    seen: set[str] = set()

    def _add(dom: str) -> None:
        if dom not in seen:
            seen.add(dom)
            candidates.append(dom)

    # Prefer full brand slug first when a vertical qualifier (e.g. "Health", "Therapeutics") was stripped
    if full_slug != core_slug and len(full_slug) <= 28:
        _add(f"{full_slug}.com")
    _add(f"{core_slug}.com")
    if is_software_tech:
        _add(f"{core_slug}.ai")
        _add(f"{core_slug}.io")

    return candidates[:3]


def _is_public_ip(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return (
        ip_obj.is_global
        and not ip_obj.is_private
        and not ip_obj.is_loopback
        and not ip_obj.is_link_local
        and not ip_obj.is_multicast
        and not ip_obj.is_reserved
    )


def _classify_email_provider(mx_hosts: list[str], spf_record: str | None) -> str:
    joined = " ".join(mx_hosts).lower()
    spf_l = (spf_record or "").lower()
    if any(k in joined for k in ("google.com", "googlemail.com")) or "_spf.google.com" in spf_l:
        return "Google Workspace"
    if any(k in joined for k in ("outlook.com", "protection.outlook.com")) or "protection.outlook.com" in spf_l:
        return "Microsoft 365"
    if "protonmail.ch" in joined:
        return "Proton Mail"
    if "zoho." in joined:
        return "Zoho Mail"
    if "mimecast" in joined:
        return "Mimecast"
    if "pphosted.com" in joined:
        return "Proofpoint"
    if "fastmail" in joined:
        return "Fastmail"
    if mx_hosts:
        return "Custom / Self-Hosted"
    return "None"


async def _resolve_domain_dns(domain: str, resolver: dns.asyncresolver.Resolver) -> dict[str, Any]:
    has_public_ip = False
    mx_hosts: list[str] = []
    spf_rec: str | None = None
    dmarc_rec: str | None = None

    async def _q(name: str, rtype: str) -> list[str]:
        try:
            ans = await resolver.resolve(name, rtype)
            return [r.to_text() for r in ans]
        except Exception:
            return []

    a_recs, mx_recs, txt_recs, dmarc_recs = await asyncio.gather(
        _q(domain, "A"),
        _q(domain, "MX"),
        _q(domain, "TXT"),
        _q(f"_dmarc.{domain}", "TXT"),
    )

    public_ips = [ip for ip in a_recs if _is_public_ip(ip)]
    has_public_ip = len(public_ips) > 0

    for rec in mx_recs:
        parts = rec.split()
        if len(parts) >= 2:
            host = parts[1].rstrip(".").lower()
            if host and host != ".":
                mx_hosts.append(host)

    for raw_txt in txt_recs:
        cleaned = raw_txt.replace('" "', "").strip('"')
        if cleaned.lower().startswith("v=spf1"):
            spf_rec = cleaned
            break

    for raw_txt in dmarc_recs:
        cleaned = raw_txt.replace('" "', "").strip('"')
        if cleaned.lower().startswith("v=dmarc1"):
            dmarc_rec = cleaned
            break

    has_mx = len(mx_hosts) > 0
    has_spf = spf_rec is not None
    has_dmarc = dmarc_rec is not None

    deliv_score = 0
    if has_mx:
        deliv_score = 45
        if has_spf:
            deliv_score += 18 if ("-all" in (spf_rec or "").lower() or "~all" in (spf_rec or "").lower()) else 10
        if has_dmarc:
            dl = (dmarc_rec or "").lower()
            if "p=reject" in dl:
                deliv_score += 25
            elif "p=quarantine" in dl:
                deliv_score += 20
            else:
                deliv_score += 10
        if has_public_ip:
            deliv_score += 12

    return {
        "hasPublicIp": has_public_ip,
        "hasMx": has_mx,
        "mxHosts": mx_hosts[:5],
        "hasSpf": has_spf,
        "hasDmarc": has_dmarc,
        "emailProvider": _classify_email_provider(mx_hosts, spf_rec),
        "deliverabilityScore": min(100, deliv_score),
    }


def _evaluate_homepage_brand_match(
    *,
    html_text: str,
    entity_name: str,
    city: str,
    state: str,
    executives: list[dict[str, Any]],
) -> tuple[str, str | None, str | None]:
    """Verify whether fetched homepage genuinely belongs to the Form D issuer.

    Returns (confidence: 'verified_high'|'probable_medium'|'unverified', title, meta_desc).
    """
    head_l = html_text[:60_000].lower()
    if any(marker in head_l for marker in PARKED_DOMAIN_MARKERS):
        return "unverified", None, None

    soup = BeautifulSoup(html_text[:200_000], "html.parser")
    title = soup.title.get_text(" ", strip=True)[:160] if soup.title else None
    og_site = None
    og_tag = soup.find("meta", attrs={"property": "og:site_name"})
    if og_tag and og_tag.get("content"):
        og_site = str(og_tag["content"]).strip()[:120]

    meta_desc = None
    md_tag = soup.find("meta", attrs={"name": re.compile(r"^description$", re.I)}) or soup.find(
        "meta", attrs={"property": "og:description"}
    )
    if md_tag and md_tag.get("content"):
        meta_desc = str(md_tag["content"]).strip()[:240]

    for junk in soup(["script", "style", "noscript", "svg"]):
        junk.decompose()
    visible_text = soup.get_text(" ", strip=True)[:12_000]
    visible_l = visible_text.lower()
    header_l = f"{title or ''} {og_site or ''}".lower()

    if len(visible_text) < 40:
        return "unverified", title, meta_desc

    brand = _strip_legal_suffixes(entity_name)
    brand_tokens = [t for t in re.findall(r"[a-z0-9]+", brand.lower()) if len(t) >= 3]
    if not brand_tokens:
        return "unverified", title, meta_desc

    core_tokens = [t for t in brand_tokens if t not in DOMAIN_NOISE_WORDS] or brand_tokens
    primary_token = core_tokens[0]
    joined_core = "".join(core_tokens)

    # Strict check: primary brand token or joined core must appear in title/og_site or copyright/body
    in_header = bool(
        re.search(rf"\b{re.escape(primary_token)}\b", header_l)
        or (len(joined_core) >= 5 and joined_core in re.sub(r"[^a-z0-9]", "", header_l))
    )
    all_core_in_body = all(re.search(rf"\b{re.escape(tok)}\b", visible_l) for tok in core_tokens[:2])

    if not in_header and not all_core_in_body:
        return "unverified", title, meta_desc

    # Corroboration signals (location, executive surname, distinctive brand name, or full legal match)
    corroborated = False
    if city and len(city) >= 4 and city.lower() in visible_l:
        corroborated = True
    if not corroborated and executives:
        for ex in executives[:3]:
            ln = (ex.get("lastName") or "").strip().lower()
            if len(ln) >= 4 and re.search(rf"\b{re.escape(ln)}\b", visible_l):
                corroborated = True
                break
    if not corroborated and entity_name.lower() in visible_l:
        corroborated = True
    if not corroborated and len(joined_core) >= 7 and in_header and all_core_in_body:
        corroborated = True

    if in_header and corroborated:
        return "verified_high", title, meta_desc
    if in_header or (all_core_in_body and corroborated):
        return "probable_medium", title, meta_desc
    return "unverified", title, meta_desc


async def enrich_company_domain(
    record: dict[str, Any],
    *,
    web_client: httpx.AsyncClient,
    resolver: dns.asyncresolver.Resolver,
    timeout_secs: float = 5.0,
) -> dict[str, Any]:
    """Best-effort, zero-hallucination company domain verification + live DNS deliverability."""
    defaults: dict[str, Any] = {
        "resolvedDomain": None,
        "resolvedWebsiteUrl": None,
        "domainConfidence": "unverified",
        "websiteTitle": None,
        "websiteSummary": None,
        "emailProvider": "None",
        "hasMx": False,
        "hasSpf": False,
        "hasDmarc": False,
        "deliverabilityScore": 0,
    }
    record.update(defaults)

    # Never guess websites for passive funds, SPVs, or address-named real estate LPs
    if record.get("isPassiveVehicle") or record.get("isPooledInvestmentFund"):
        return record

    candidates = generate_domain_candidates(
        record.get("entityName") or "",
        record.get("industryGroup") or "",
    )
    if not candidates:
        return record

    best_match: dict[str, Any] | None = None
    for cand in candidates:
        dns_info = await _resolve_domain_dns(cand, resolver)
        if not dns_info["hasPublicIp"]:
            continue

        try:
            resp = await web_client.get(
                f"https://{cand}/",
                timeout=httpx.Timeout(timeout_secs, connect=min(3.5, timeout_secs)),
                follow_redirects=True,
            )
        except httpx.HTTPError:
            continue

        if resp.status_code >= 400 or "text/html" not in resp.headers.get("content-type", "").lower():
            continue

        confidence, title, meta_desc = _evaluate_homepage_brand_match(
            html_text=resp.text,
            entity_name=record.get("entityName") or "",
            city=record.get("city") or "",
            state=record.get("state") or "",
            executives=record.get("executives") or [],
        )
        if confidence == "unverified":
            continue

        match_payload = {
            "resolvedDomain": cand,
            "resolvedWebsiteUrl": str(resp.url),
            "domainConfidence": confidence,
            "websiteTitle": title,
            "websiteSummary": meta_desc,
            "emailProvider": dns_info["emailProvider"],
            "hasMx": dns_info["hasMx"],
            "hasSpf": dns_info["hasSpf"],
            "hasDmarc": dns_info["hasDmarc"],
            "deliverabilityScore": dns_info["deliverabilityScore"],
        }
        if confidence == "verified_high":
            best_match = match_payload
            break
        if best_match is None:
            best_match = match_payload

    if best_match:
        record.update(best_match)

    # Recompute transparent lead score & outreach angle with enriched domain evidence
    score, tier, breakdown = compute_lead_score_with_breakdown(record)
    record["leadScore"] = score
    record["leadTier"] = tier
    record["leadScoreBreakdown"] = breakdown
    record["outreachAngle"] = build_outreach_angle(record)
    return record


def parse_form_d_xml(
    xml_text: str,
    *,
    fallback_file_date: str,
    accession_number: str,
    cik_str: str,
    xml_url: str,
    filing_url: str,
    extracted_at: str,
) -> dict[str, Any] | None:
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return None

    # Strip XML namespace if present
    for el in root.iter():
        if "}" in el.tag:
            el.tag = el.tag.split("}", 1)[1]

    submission_type = _text(root, "submissionType", "D")
    issuer = root.find("primaryIssuer")
    addr = issuer.find("issuerAddress") if issuer is not None else None
    offering = root.find("offeringData")

    entity_name = _text(issuer, "entityName")
    cik = _text(issuer, "cik") or cik_str
    entity_type = _text(issuer, "entityType")
    jurisdiction = _text(issuer, "jurisdictionOfInc")
    phone = _text(issuer, "issuerPhoneNumber") or None
    year_of_inc = _text(issuer, "yearOfInc/value") or None

    previous_names: list[str] = []
    if issuer is not None:
        prev_parent = issuer.find("issuerPreviousNameList")
        if prev_parent is not None:
            for val in prev_parent.findall("value"):
                if val.text and val.text.strip() and val.text.strip().lower() != "none":
                    previous_names.append(val.text.strip())

    street = _text(addr, "street1")
    city = _text(addr, "city")
    state = _text(addr, "stateOrCountry")
    zip_code = _text(addr, "zipCode")

    # Industry & pooled fund detection
    industry_group = _text(offering, "industryGroup/industryGroupType", "Other")
    inv_fund_type = _text(offering, "industryGroup/investmentFundInfo/investmentFundType")
    industry_display = f"{industry_group} ({inv_fund_type})" if inv_fund_type else industry_group

    is_pooled_fund_xml = bool(inv_fund_type) or any(
        kw in industry_display.lower() for kw in POOLED_FUND_KEYWORDS
    )

    # Deep Form D XML signals: securities offered, duration, M&A, placement agents, use of proceeds
    sec_node = offering.find("typesOfSecuritiesOffered") if offering is not None else None
    securities_offered: list[str] = []
    if _bool_xml(sec_node, "isEquityType"):
        securities_offered.append("Equity")
    if _bool_xml(sec_node, "isDebtType"):
        securities_offered.append("Debt")
    if _bool_xml(sec_node, "isOptionToAcquireType"):
        securities_offered.append("Option / Warrant")
    if _bool_xml(sec_node, "isSecurityToBeAcquiredType"):
        securities_offered.append("Security to be Acquired")
    if _bool_xml(sec_node, "isPooledInvestmentFundType"):
        securities_offered.append("Pooled Investment Fund")
    if _bool_xml(sec_node, "isTenantInCommonType"):
        securities_offered.append("Tenant-in-Common")
    if _bool_xml(sec_node, "isMineralPropertyType"):
        securities_offered.append("Mineral Property")
    other_sec_desc = _text(sec_node, "descriptionOfOtherType") or None
    if _bool_xml(sec_node, "isOtherType") or other_sec_desc:
        securities_offered.append("Other")

    is_safe_or_convertible = bool(other_sec_desc and SAFE_CONVERTIBLE_RE.search(other_sec_desc))
    if is_safe_or_convertible and "SAFE / Convertible" not in securities_offered:
        securities_offered.append("SAFE / Convertible")

    is_more_than_one_year = _bool_xml(offering, "durationOfOffering/moreThanOneYear")
    is_business_combination = _bool_xml(
        offering, "businessCombinationTransaction/isBusinessCombinationTransaction"
    )
    gross_proceeds_execs = _num(_text(offering, "useOfProceeds/grossProceedsUsed/dollarAmount"))

    placement_agents: list[str] = []
    if offering is not None:
        comp_list = offering.find("salesCompensationList")
        if comp_list is not None:
            for recip in comp_list.findall("recipient"):
                r_name = _text(recip, "recipientName")
                if r_name and r_name not in placement_agents:
                    placement_agents.append(r_name)

    revenue_range = _text(offering, "issuerSize/revenueRange", "Not Disclosed")
    is_amendment_raw = _text(offering, "typeOfFiling/newOrAmendment/isAmendment").lower()
    is_amendment = is_amendment_raw == "true" or submission_type.upper().endswith("/A")
    date_of_first_sale = _text(offering, "typeOfFiling/dateOfFirstSale/value") or None

    exemptions: list[str] = []
    if offering is not None:
        ex_parent = offering.find("federalExemptionsExclusions")
        if ex_parent is not None:
            for item in ex_parent.findall("item"):
                if item.text and item.text.strip():
                    exemptions.append(item.text.strip())

    min_inv = _num(_text(offering, "minimumInvestmentAccepted"))
    total_offering = _num(_text(offering, "offeringSalesAmounts/totalOfferingAmount"))
    total_sold = _num(_text(offering, "offeringSalesAmounts/totalAmountSold"))
    total_remaining = _num(_text(offering, "offeringSalesAmounts/totalRemaining"))
    pct_sold: float | None = None
    if total_offering and total_offering > 0 and total_sold is not None:
        pct_sold = round((total_sold / total_offering) * 100.0, 1)

    total_investors = _int(_text(offering, "investors/totalNumberAlreadyInvested"))

    # Executives / related persons (with CRM-ready flat first/last/title)
    executives: list[dict[str, Any]] = []
    rel_list = root.find("relatedPersonsList")
    if rel_list is not None:
        for person in rel_list.findall("relatedPersonInfo"):
            fn = _text(person, "relatedPersonName/firstName")
            mn = _text(person, "relatedPersonName/middleName")
            ln = _text(person, "relatedPersonName/lastName")
            full_name = " ".join(p for p in (fn, mn, ln) if p).strip()
            roles = [
                r.text.strip()
                for r in person.findall("relatedPersonRelationshipList/relationship")
                if r.text and r.text.strip()
            ]
            clar = _text(person, "relationshipClarification")
            p_city = _text(person, "relatedPersonAddress/city")
            p_state = _text(person, "relatedPersonAddress/stateOrCountry")
            if full_name:
                executives.append(
                    {
                        "name": full_name,
                        "firstName": fn or None,
                        "lastName": ln or None,
                        "roles": roles,
                        "clarification": clar or None,
                        "city": p_city or None,
                        "state": p_state or None,
                    }
                )

    # Prefer an Executive Officer as the primary CRM contact over a passive Director/Promoter
    primary_exec_obj: dict[str, Any] | None = None
    for ex in executives:
        if any("executive" in r.lower() for r in ex["roles"]):
            primary_exec_obj = ex
            break
    if primary_exec_obj is None and executives:
        primary_exec_obj = executives[0]

    primary_exec: str | None = None
    primary_exec_first: str | None = None
    primary_exec_last: str | None = None
    primary_exec_title: str | None = None
    if primary_exec_obj:
        role_txt = ", ".join(primary_exec_obj["roles"]) if primary_exec_obj["roles"] else "Related Person"
        primary_exec = f"{primary_exec_obj['name']} ({role_txt})"
        primary_exec_first = primary_exec_obj.get("firstName")
        primary_exec_last = primary_exec_obj.get("lastName")
        primary_exec_title = primary_exec_obj.get("clarification") or role_txt

    entity_class, is_passive_vehicle = classify_entity(
        entity_name=entity_name,
        entity_type=entity_type,
        industry_display=industry_display,
        is_pooled_fund_xml=is_pooled_fund_xml,
        securities_offered=securities_offered,
        is_more_than_one_year=is_more_than_one_year,
        year_of_inc=year_of_inc,
    )
    is_pooled_fund = is_pooled_fund_xml or entity_class == "pooled_fund"

    round_stage = infer_round_stage(
        total_offering=total_offering,
        total_sold=total_sold,
        securities_offered=securities_offered,
        is_safe_or_convertible=is_safe_or_convertible,
        entity_classification=entity_class,
    )

    company_li_url, exec_li_url = build_search_urls(
        entity_name,
        primary_exec_obj["name"] if primary_exec_obj else None,
        city,
        state,
    )

    record: dict[str, Any] = {
        "entityName": entity_name,
        "previousEntityNames": previous_names,
        "cik": cik.zfill(10) if cik.isdigit() else cik,
        "accessionNumber": accession_number,
        "filingType": submission_type,
        "isAmendment": is_amendment,
        "fileDate": fallback_file_date,
        "dateOfFirstSale": date_of_first_sale,
        "industryGroup": industry_display,
        "entityClassification": entity_class,
        "isPooledInvestmentFund": is_pooled_fund,
        "isPassiveVehicle": is_passive_vehicle,
        "roundStage": round_stage,
        "securitiesOffered": securities_offered,
        "otherSecurityDescription": other_sec_desc,
        "isSafeOrConvertible": is_safe_or_convertible,
        "isMoreThanOneYear": is_more_than_one_year,
        "isBusinessCombination": is_business_combination,
        "placementAgents": placement_agents,
        "grossProceedsUsedByExecsUsd": gross_proceeds_execs,
        "entityType": entity_type,
        "yearOfInc": year_of_inc,
        "jurisdictionOfInc": jurisdiction,
        "revenueRange": revenue_range,
        "street": street,
        "city": city,
        "state": state,
        "zipCode": zip_code,
        "phone": phone,
        "totalOfferingAmountUsd": total_offering,
        "totalAmountSoldUsd": total_sold,
        "totalRemainingUsd": total_remaining,
        "percentSold": pct_sold,
        "minimumInvestmentUsd": min_inv,
        "totalInvestors": total_investors,
        "exemptions": exemptions,
        "primaryExecutive": primary_exec,
        "primaryExecFirstName": primary_exec_first,
        "primaryExecLastName": primary_exec_last,
        "primaryExecTitle": primary_exec_title,
        "executives": executives,
        "resolvedDomain": None,
        "resolvedWebsiteUrl": None,
        "domainConfidence": "unverified",
        "websiteTitle": None,
        "websiteSummary": None,
        "emailProvider": "None",
        "hasMx": False,
        "hasSpf": False,
        "hasDmarc": False,
        "deliverabilityScore": 0,
        "companyLinkedInSearchUrl": company_li_url,
        "execLinkedInSearchUrl": exec_li_url,
        "outreachAngle": "",
        "leadScore": 0,
        "leadTier": "C_MONITOR",
        "leadScoreBreakdown": {},
        "filingUrl": filing_url,
        "xmlUrl": xml_url,
        "status": "ok",
        "billable": True,
        "errorCode": None,
        "extractedAt": extracted_at,
    }
    score, tier, breakdown = compute_lead_score_with_breakdown(record)
    record["leadScore"] = score
    record["leadTier"] = tier
    record["leadScoreBreakdown"] = breakdown
    record["outreachAngle"] = build_outreach_angle(record)
    return record


def matches_lead_filters(
    record: dict[str, Any],
    *,
    exclude_pooled_funds: bool,
    exclude_spv_and_real_estate: bool = False,
    industry_groups: list[str],
    states: list[str],
    min_offering_usd: float | None,
    min_sold_usd: float | None,
    min_lead_score: int = 0,
) -> bool:
    if exclude_pooled_funds and record["isPooledInvestmentFund"]:
        return False
    if exclude_spv_and_real_estate and record.get("isPassiveVehicle"):
        return False
    if industry_groups:
        ind_l = record["industryGroup"].lower()
        if not any(g in ind_l for g in industry_groups):
            return False
    if states:
        st_u = record["state"].upper()
        if st_u not in states:
            return False
    if min_offering_usd is not None:
        off = record.get("totalOfferingAmountUsd")
        if off is None or off < min_offering_usd:
            return False
    if min_sold_usd is not None:
        sold = record.get("totalAmountSoldUsd")
        if sold is None or sold < min_sold_usd:
            return False
    if min_lead_score > 0 and int(record.get("leadScore") or 0) < min_lead_score:
        return False
    return True


def build_funding_digest_markdown(
    records: list[dict[str, Any]],
    *,
    start_date: str,
    end_date: str,
    scanned_count: int,
    filtered_out_count: int,
    deduped_count: int,
) -> str:
    """Build a stakeholder-ready Markdown Deal Digest for the Apify Key-Value Store."""
    valid = [r for r in records if r.get("status") == "ok"]
    total_raised = sum(float(r.get("totalAmountSoldUsd") or 0.0) for r in valid)
    verified_domains = sum(1 for r in valid if r.get("resolvedDomain"))
    hot_count = sum(1 for r in valid if r.get("leadTier") == "A_HOT")

    lines = [
        f"# US Form D Startup Funding Intelligence Digest ({start_date} to {end_date})",
        "",
        "## Executive Summary",
        f"- **Qualified Operating Leads Billed**: `{len(valid)}` (`A_HOT`: {hot_count})",
        f"- **Noise Filtered Out Before Billing ($0.00)**: `{filtered_out_count}` passive funds / SPVs / non-matching + `{deduped_count}` duplicates",
        f"- **Raw SEC Form D XMLs Scanned**: `{scanned_count}`",
        f"- **Total Verified Capital Raised (Disclosed)**: `{_format_usd_short(total_raised)}`",
        f"- **Verified Live Company Domains Found**: `{verified_domains} / {len(valid)}`",
        "",
    ]

    if valid:
        by_stage: dict[str, int] = {}
        for r in valid:
            st = str(r.get("roundStage") or "Other")
            by_stage[st] = by_stage.get(st, 0) + 1
        lines.append("## Stage Breakdown")
        for st, cnt in sorted(by_stage.items(), key=lambda kv: kv[1], reverse=True):
            lines.append(f"- **{st}**: {cnt}")
        lines.append("")

        lines.extend(
            [
                "## Top CRM-Ready Leads",
                "| Score / Tier | Company | Stage | Raised | Industry | HQ | Primary Executive | Verified Domain / Mail | Filing |",
                "|---|---|---|---:|---|---|---|---|---|",
            ]
        )
        ranked = sorted(
            valid,
            key=lambda r: (int(r.get("leadScore") or 0), float(r.get("totalAmountSoldUsd") or 0.0)),
            reverse=True,
        )
        for r in ranked[:30]:
            dom_txt = (
                f"`{r['resolvedDomain']}` ({r.get('domainConfidence')}, {r.get('emailProvider')})"
                if r.get("resolvedDomain")
                else "unverified"
            )
            hq = ", ".join(p for p in (r.get("city"), r.get("state")) if p) or "-"
            exec_txt = r.get("primaryExecutive") or "-"
            lines.append(
                f"| **{r.get('leadScore')}** ({r.get('leadTier')}) | {r.get('entityName')} | "
                f"{r.get('roundStage')} | {_format_usd_short(r.get('totalAmountSoldUsd'))} | "
                f"{r.get('industryGroup')} | {hq} | {exec_txt} | {dom_txt} | "
                f"[SEC Filing]({r.get('filingUrl')}) |"
            )
    else:
        lines.append("_No filings matched the configured filters in this date window ($0.00 billed for records)._")

    lines.append("")
    lines.append("_Generated deterministically from official SEC EDGAR Form D XML filings and live public DNS/HTTPS verification._")
    return "\n".join(lines)


async def search_efts_hits(
    client: httpx.AsyncClient,
    limiter: RateLimiter,
    *,
    start_date: str,
    end_date: str,
    forms: str,
    keyword: str,
    offset: int,
    size: int,
    timeout_secs: float,
) -> tuple[list[dict[str, Any]], int]:
    params: dict[str, Any] = {
        "forms": forms,
        "dateRange": "custom",
        "startdt": start_date,
        "enddt": end_date,
        "from": offset,
        "size": size,
    }
    if keyword:
        params["q"] = keyword

    await limiter.wait()
    resp = await client.get(EFTS_SEARCH_URL, params=params, timeout=timeout_secs)
    resp.raise_for_status()
    data = resp.json()
    hits_obj = data.get("hits") or {}
    total_val = hits_obj.get("total", {}).get("value", 0)
    return hits_obj.get("hits") or [], int(total_val)


async def fetch_and_parse_hit(
    hit: dict[str, Any],
    *,
    client: httpx.AsyncClient,
    limiter: RateLimiter,
    timeout_secs: float,
) -> dict[str, Any] | None:
    src = hit.get("_source") or {}
    adsh = str(src.get("adsh") or "").strip()
    ciks = src.get("ciks") or []
    if not adsh or not ciks:
        return None
    cik_raw = str(ciks[0]).strip()
    if not cik_raw.isdigit():
        return None
    cik_int = str(int(cik_raw))
    adsh_nodash = adsh.replace("-", "")

    hit_id = str(hit.get("_id") or "")
    doc_name = hit_id.split(":", 1)[1] if ":" in hit_id else "primary_doc.xml"
    if not doc_name.lower().endswith(".xml"):
        doc_name = "primary_doc.xml"

    xml_url = f"{ARCHIVE_BASE_URL}/{cik_int}/{adsh_nodash}/{doc_name}"
    filing_url = f"{ARCHIVE_BASE_URL}/{cik_int}/{adsh_nodash}/{adsh}-index.htm"
    file_date = str(src.get("file_date") or "")

    for attempt in range(2):
        await limiter.wait()
        try:
            resp = await client.get(xml_url, timeout=timeout_secs, follow_redirects=True)
            if resp.status_code == 200 and "<edgarSubmission" in resp.text:
                return parse_form_d_xml(
                    resp.text,
                    fallback_file_date=file_date,
                    accession_number=adsh,
                    cik_str=cik_raw,
                    xml_url=xml_url,
                    filing_url=filing_url,
                    extracted_at=utc_now_iso(),
                )
            if resp.status_code == 429 and attempt == 0:
                await asyncio.sleep(1.5)
                continue
            return None
        except httpx.HTTPError:
            if attempt == 0:
                await asyncio.sleep(0.8)
            else:
                return None
    return None
