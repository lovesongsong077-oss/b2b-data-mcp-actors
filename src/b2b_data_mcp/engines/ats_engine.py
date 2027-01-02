from __future__ import annotations

import asyncio
import datetime
import html
import re
import urllib.parse
from dataclasses import dataclass
from typing import Any

import httpx
from bs4 import BeautifulSoup

DEFAULT_BOARDS = [
    "greenhouse:anthropic",
    "ashby:linear",
    "lever:zoox",
]

SLUG_VALID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,80}$")

# Precision word-boundary tech & SaaS buying-intent detectors (avoids English stopword false positives)
TECH_SIGNAL_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("Snowflake", re.compile(r"\bSnowflake\b", re.I)),
    ("Databricks", re.compile(r"\bDatabricks\b", re.I)),
    ("BigQuery", re.compile(r"\bBigQuery\b", re.I)),
    ("Redshift", re.compile(r"\bRedshift\b", re.I)),
    ("ClickHouse", re.compile(r"\bClickHouse\b", re.I)),
    ("dbt", re.compile(r"\bdbt\b")),
    ("Airflow", re.compile(r"\bAirflow\b", re.I)),
    ("Kafka", re.compile(r"\bKafka\b", re.I)),
    ("Spark", re.compile(r"\b(?:Apache\s+)?Spark\b", re.I)),
    ("Kubernetes", re.compile(r"\b(?:Kubernetes|K8s)\b", re.I)),
    ("Docker", re.compile(r"\bDocker\b", re.I)),
    ("Terraform", re.compile(r"\bTerraform\b", re.I)),
    ("AWS", re.compile(r"\b(?:AWS|Amazon Web Services)\b", re.I)),
    ("GCP", re.compile(r"\b(?:GCP|Google Cloud)\b", re.I)),
    ("Azure", re.compile(r"\bAzure\b", re.I)),
    ("Datadog", re.compile(r"\bDatadog\b", re.I)),
    ("CrowdStrike", re.compile(r"\bCrowdStrike\b", re.I)),
    ("Okta", re.compile(r"\bOkta\b", re.I)),
    ("Python", re.compile(r"\bPython\b", re.I)),
    ("TypeScript", re.compile(r"\bTypeScript\b", re.I)),
    ("Golang", re.compile(r"\bGolang\b", re.I)),
    ("Rust", re.compile(r"\bRust\b")),
    ("React", re.compile(r"\bReact(?:\.js|JS)?\b", re.I)),
    ("Next.js", re.compile(r"\bNext\.js\b", re.I)),
    ("PostgreSQL", re.compile(r"\bPostgres(?:QL)?\b", re.I)),
    ("Supabase", re.compile(r"\bSupabase\b", re.I)),
    ("OpenAI", re.compile(r"\bOpenAI\b", re.I)),
    ("Anthropic", re.compile(r"\b(?:Anthropic|Claude)\b", re.I)),
    ("PyTorch", re.compile(r"\bPyTorch\b", re.I)),
    ("LangChain", re.compile(r"\bLangChain\b", re.I)),
    ("Salesforce", re.compile(r"\b(?:Salesforce|SFDC)\b", re.I)),
    ("HubSpot", re.compile(r"\bHubSpot\b", re.I)),
    ("Marketo", re.compile(r"\bMarketo\b", re.I)),
    ("Gong", re.compile(r"\bGong\.io\b|\bGong\b")),
    ("Outreach", re.compile(r"\bOutreach\.io\b")),
    ("Clay", re.compile(r"\bClay\.com\b")),
    ("Stripe", re.compile(r"\bStripe\b")),
    ("NetSuite", re.compile(r"\bNetSuite\b", re.I)),
    ("Workday", re.compile(r"\bWorkday\b", re.I)),
    ("Looker", re.compile(r"\bLooker\b", re.I)),
    ("Tableau", re.compile(r"\bTableau\b", re.I)),
    ("Power BI", re.compile(r"\bPower\s?BI\b", re.I)),
    ("Figma", re.compile(r"\bFigma\b", re.I)),
]

# Matches ranges like "$160,000 - $230,000", "$150k – $210k", "€85,000 - €115,000", "£70,000 to £95,000"
SALARY_RANGE_REGEX = re.compile(
    r"(?P<sym>[$€£]|USD\s*|EUR\s*|GBP\s*|CAD\s*)"
    r"(?P<min>\d{2,3}(?:,\d{3})+|\d{2,3}(?:\.\d+)?\s*[kK])"
    r"\s*(?:[-–—~]|to)\s*"
    r"(?:[$€£]|USD\s*|EUR\s*|GBP\s*|CAD\s*)?"
    r"(?P<max>\d{2,3}(?:,\d{3})+|\d{2,3}(?:\.\d+)?\s*[kK])",
    re.IGNORECASE,
)


@dataclass
class BoardSpec:
    raw: str
    provider: str | None  # 'greenhouse' | 'lever' | 'ashby' | None (auto-detect)
    slug: str
    invalid_reason: str | None = None


def parse_board_spec(raw_spec: str) -> BoardSpec:
    raw = (raw_spec or "").strip()
    if not raw:
        return BoardSpec(raw=raw_spec or "", provider=None, slug="", invalid_reason="Empty board specification")

    # Shorthand provider:slug
    if ":" in raw and "://" not in raw:
        prov, slug = raw.split(":", 1)
        prov_low = prov.strip().lower()
        slug_clean = slug.strip().strip("/")
        if prov_low not in {"greenhouse", "lever", "ashby"}:
            return BoardSpec(
                raw=raw,
                provider=prov_low,
                slug=slug_clean,
                invalid_reason=f"Unsupported ATS provider '{prov_low}' (use greenhouse, lever, or ashby)",
            )
        if not SLUG_VALID.match(slug_clean):
            return BoardSpec(raw=raw, provider=prov_low, slug=slug_clean, invalid_reason="Invalid board slug syntax")
        return BoardSpec(raw=raw, provider=prov_low, slug=slug_clean)

    # Full URL parsing
    if "://" in raw or "/" in raw:
        candidate = raw if "://" in raw else "https://" + raw
        try:
            parsed = urllib.parse.urlsplit(candidate)
        except ValueError:
            return BoardSpec(raw=raw, provider=None, slug="", invalid_reason="Malformed board URL")
        host = (parsed.hostname or "").lower()
        segs = [s for s in parsed.path.split("/") if s]
        if "greenhouse.io" in host:
            # Handle boards.greenhouse.io/<slug>, job-boards.greenhouse.io/<slug>, boards-api.greenhouse.io/v1/boards/<slug>/jobs
            if "boards" in segs and segs.index("boards") + 1 < len(segs):
                slug_clean = segs[segs.index("boards") + 1]
            elif segs:
                slug_clean = segs[0]
            else:
                return BoardSpec(raw=raw, provider="greenhouse", slug="", invalid_reason="Missing Greenhouse board slug in URL")
            if not SLUG_VALID.match(slug_clean):
                return BoardSpec(raw=raw, provider="greenhouse", slug=slug_clean, invalid_reason="Invalid Greenhouse slug")
            return BoardSpec(raw=raw, provider="greenhouse", slug=slug_clean)

        if "lever.co" in host:
            # jobs.lever.co/<slug> or api.lever.co/v0/postings/<slug>
            if "postings" in segs and segs.index("postings") + 1 < len(segs):
                slug_clean = segs[segs.index("postings") + 1]
            elif segs:
                slug_clean = segs[0]
            else:
                return BoardSpec(raw=raw, provider="lever", slug="", invalid_reason="Missing Lever board slug in URL")
            if not SLUG_VALID.match(slug_clean):
                return BoardSpec(raw=raw, provider="lever", slug=slug_clean, invalid_reason="Invalid Lever slug")
            return BoardSpec(raw=raw, provider="lever", slug=slug_clean)

        if "ashbyhq.com" in host:
            # jobs.ashbyhq.com/<slug> or api.ashbyhq.com/posting-api/job-board/<slug>
            if "job-board" in segs and segs.index("job-board") + 1 < len(segs):
                slug_clean = segs[segs.index("job-board") + 1]
            elif segs:
                slug_clean = segs[0]
            else:
                return BoardSpec(raw=raw, provider="ashby", slug="", invalid_reason="Missing Ashby board slug in URL")
            if not SLUG_VALID.match(slug_clean):
                return BoardSpec(raw=raw, provider="ashby", slug=slug_clean, invalid_reason="Invalid Ashby slug")
            return BoardSpec(raw=raw, provider="ashby", slug=slug_clean)

        return BoardSpec(
            raw=raw,
            provider=None,
            slug=host,
            invalid_reason="URL does not match Greenhouse, Lever, or Ashby domains; pass a company slug instead",
        )

    # Bare company slug -> auto-detect across all 3 ATS APIs
    if not SLUG_VALID.match(raw):
        return BoardSpec(raw=raw, provider=None, slug=raw, invalid_reason="Invalid company slug syntax")
    return BoardSpec(raw=raw, provider=None, slug=raw)


def html_to_plain_text(raw_html: str | None) -> str:
    if not raw_html:
        return ""
    unescaped = html.unescape(raw_html)
    soup = BeautifulSoup(unescaped, "html.parser")
    text = soup.get_text(separator=" ", strip=True)
    return re.sub(r"\s+", " ", text).strip()


def extract_tech_signals(text: str) -> list[str]:
    if not text:
        return []
    found = [label for label, pat in TECH_SIGNAL_PATTERNS if pat.search(text)]
    return sorted(set(found))


def classify_department(dept: str | None, title: str | None) -> str:
    combined = f"{dept or ''} {title or ''}".lower()
    if any(k in combined for k in ("engineer", "software", "developer", "ai", "machine learning", "ml", "research", "data", "infra", "security", "sre", "devops", "platform", "qa")):
        return "Engineering & AI"
    if any(k in combined for k in ("sales", "account executive", "sdr", "bdr", "solutions", "revenue", "gtm", "go-to-market", "customer success", "partnerships", "business development", "commercial")):
        return "Sales & GTM"
    if any(k in combined for k in ("marketing", "growth", "brand", "communications", "comms", "content", "demand gen", "community", "events")):
        return "Marketing & Growth"
    if any(k in combined for k in ("product", "design", "ux", "ui", "creative")):
        return "Product & Design"
    if any(k in combined for k in ("finance", "accounting", "operations", "ops", "strategy", "procurement", "supply chain", "workplace", "it ")):
        return "Operations & Finance"
    if any(k in combined for k in ("people", "talent", "recruiting", "recruiter", "hr", "human resources", "legal", "counsel", "compliance", "policy")):
        return "People & Legal"
    return "Other"


def classify_seniority(title: str | None) -> str:
    t = (title or "").lower()
    if re.search(r"\b(?:chief|cto|cfo|coo|cmo|cro|ciso|vp|vice president|svp|evp)\b", t):
        return "Executive"
    if re.search(r"\b(?:director|head of)\b", t):
        return "Director / Head"
    if re.search(r"\b(?:principal|staff|distinguished|fellow)\b", t):
        return "Principal / Staff"
    if re.search(r"\b(?:senior|sr\.?|lead|manager)\b", t):
        return "Senior / Lead"
    if re.search(r"\b(?:intern|internship|junior|jr\.?|entry|new grad|apprentice)\b", t):
        return "Intern / Entry"
    return "Mid / IC"


def parse_salary_from_text(text: str) -> tuple[float | None, float | None, str | None, str | None]:
    if not text:
        return None, None, None, None
    m = SALARY_RANGE_REGEX.search(text)
    if not m:
        return None, None, None, None

    def _to_num(s: str) -> float:
        s_clean = s.strip().lower().replace(",", "")
        if s_clean.endswith("k"):
            return float(s_clean[:-1].strip()) * 1000.0
        return float(s_clean)

    try:
        s_min = _to_num(m.group("min"))
        s_max = _to_num(m.group("max"))
    except ValueError:
        return None, None, None, None

    if s_min <= 0 or s_max < s_min or s_max > 5_000_000:
        return None, None, None, None

    sym = m.group("sym").strip().upper()
    curr_map = {"$": "USD", "USD": "USD", "€": "EUR", "EUR": "EUR", "£": "GBP", "GBP": "GBP", "CAD": "CAD"}
    currency = curr_map.get(sym, "USD")
    interval = "hour" if s_max < 500 else "year"
    return round(s_min, 2), round(s_max, 2), currency, interval


def normalize_iso_timestamp(val: Any) -> tuple[str | None, datetime.datetime | None]:
    if val is None:
        return None, None
    if isinstance(val, (int, float)):
        # Lever epoch milliseconds
        ts = float(val) / 1000.0 if val > 1e11 else float(val)
        dt = datetime.datetime.fromtimestamp(ts, tz=datetime.timezone.utc)
        return dt.strftime("%Y-%m-%dT%H:%M:%SZ"), dt
    if isinstance(val, str) and val.strip():
        s = val.strip()
        try:
            dt = datetime.datetime.fromisoformat(s.replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=datetime.timezone.utc)
            else:
                dt = dt.astimezone(datetime.timezone.utc)
            return dt.strftime("%Y-%m-%dT%H:%M:%SZ"), dt
        except ValueError:
            return s, None
    return None, None


def format_company_from_slug(slug: str) -> str:
    return slug.replace("-", " ").replace("_", " ").strip().title()


async def fetch_greenhouse_board(
    client: httpx.AsyncClient, slug: str, timeout_secs: float = 18.0
) -> tuple[int, list[dict[str, Any]], str | None]:
    url = f"https://boards-api.greenhouse.io/v1/boards/{urllib.parse.quote(slug)}/jobs?content=true"
    resp = await client.get(url, timeout=timeout_secs, follow_redirects=True)
    if resp.status_code != 200:
        return resp.status_code, [], f"Greenhouse returned HTTP {resp.status_code}"
    data = resp.json()
    jobs_raw = data.get("jobs") or []
    now_iso = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    normalized: list[dict[str, Any]] = []
    for j in jobs_raw:
        title = j.get("title")
        company = j.get("company_name") or format_company_from_slug(slug)
        depts = j.get("departments") or []
        dept_name = depts[0].get("name") if (depts and isinstance(depts[0], dict)) else None
        loc_obj = j.get("location")
        loc_name = loc_obj.get("name") if isinstance(loc_obj, dict) else (str(loc_obj) if loc_obj else None)

        plain_desc = html_to_plain_text(j.get("content"))
        full_context = f"{title or ''} {dept_name or ''} {loc_name or ''} {plain_desc}"

        # Structured Greenhouse pay_input_ranges if present, else text extraction
        s_min, s_max, s_curr, s_int = None, None, None, None
        pay_ranges = j.get("pay_input_ranges")
        if isinstance(pay_ranges, list) and pay_ranges:
            pr0 = pay_ranges[0]
            if isinstance(pr0, dict):
                min_cents = pr0.get("min_cents")
                max_cents = pr0.get("max_cents")
                if isinstance(min_cents, (int, float)) and isinstance(max_cents, (int, float)):
                    s_min = round(min_cents / 100.0, 2)
                    s_max = round(max_cents / 100.0, 2)
                    s_curr = pr0.get("currency_type") or "USD"
                    s_int = "hour" if s_max < 500 else "year"
        if s_min is None:
            s_min, s_max, s_curr, s_int = parse_salary_from_text(plain_desc)

        loc_low = (loc_name or "").lower()
        title_low = (title or "").lower()
        if "remote" in loc_low or "remote" in title_low:
            workplace = "remote"
            is_remote = True
        elif "hybrid" in loc_low or "hybrid" in plain_desc[:600].lower():
            workplace = "hybrid"
            is_remote = False
        elif loc_name:
            workplace = "onsite"
            is_remote = False
        else:
            workplace = "unspecified"
            is_remote = False

        pub_iso, pub_dt = normalize_iso_timestamp(j.get("updated_at") or j.get("first_published"))
        job_url = j.get("absolute_url")

        normalized.append({
            "status": "ok",
            "billable": True,
            "atsProvider": "greenhouse",
            "boardSlug": slug,
            "companyName": company,
            "jobId": str(j.get("id")) if j.get("id") is not None else None,
            "title": title,
            "department": dept_name,
            "departmentCategory": classify_department(dept_name, title),
            "seniorityLevel": classify_seniority(title),
            "location": loc_name,
            "workplaceType": workplace,
            "isRemote": is_remote,
            "employmentType": "Full-time",
            "salaryMin": s_min,
            "salaryMax": s_max,
            "salaryCurrency": s_curr,
            "salaryInterval": s_int,
            "techSignals": extract_tech_signals(full_context),
            "publishedAt": pub_iso,
            "_publishedDt": pub_dt,
            "_searchBlob": full_context.lower(),
            "jobUrl": job_url,
            "applyUrl": f"{job_url}#app" if job_url else None,
            "descriptionSnippet": plain_desc[:400] if plain_desc else None,
            "_fullPlainDesc": plain_desc[:8000] if plain_desc else None,
            "errorMessage": None,
            "extractedAt": now_iso,
        })
    return 200, normalized, None


async def fetch_ashby_board(
    client: httpx.AsyncClient, slug: str, timeout_secs: float = 18.0
) -> tuple[int, list[dict[str, Any]], str | None]:
    url = f"https://api.ashbyhq.com/posting-api/job-board/{urllib.parse.quote(slug)}?includeCompensation=true"
    resp = await client.get(url, timeout=timeout_secs, follow_redirects=True)
    if resp.status_code != 200:
        return resp.status_code, [], f"Ashby returned HTTP {resp.status_code}"
    data = resp.json()
    if not isinstance(data, dict) or "jobs" not in data:
        return 404, [], "Ashby board response contained no jobs array"

    jobs_raw = data.get("jobs") or []
    company = format_company_from_slug(slug)
    now_iso = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    normalized: list[dict[str, Any]] = []
    for j in jobs_raw:
        if j.get("isListed") is False:
            continue
        title = j.get("title")
        dept_name = j.get("department") or j.get("team")
        loc_name = j.get("location")
        plain_desc = (j.get("descriptionPlain") or "").strip() or html_to_plain_text(j.get("descriptionHtml"))
        plain_desc = re.sub(r"\s+", " ", plain_desc)
        full_context = f"{title or ''} {dept_name or ''} {loc_name or ''} {plain_desc}"

        s_min, s_max, s_curr, s_int = None, None, None, None
        comp = j.get("compensation")
        if isinstance(comp, dict):
            comp_str = comp.get("scrapeableCompensationSalarySummary") or comp.get("compensationTierSummary") or ""
            if comp_str:
                s_min, s_max, s_curr, s_int = parse_salary_from_text(str(comp_str))
            if s_min is None and isinstance(comp.get("summaryComponents"), list):
                for sc in comp["summaryComponents"]:
                    if isinstance(sc, dict) and sc.get("minValue") and sc.get("maxValue"):
                        s_min = float(sc["minValue"])
                        s_max = float(sc["maxValue"])
                        s_curr = sc.get("currencyCode") or "USD"
                        s_int = "hour" if s_max < 500 else "year"
                        break
        if s_min is None:
            s_min, s_max, s_curr, s_int = parse_salary_from_text(plain_desc)

        wp_raw = str(j.get("workplaceType") or "").lower()
        is_remote = bool(j.get("isRemote")) or wp_raw == "remote" or "remote" in (loc_name or "").lower()
        if is_remote:
            workplace = "remote"
        elif "hybrid" in wp_raw:
            workplace = "hybrid"
        elif "onsite" in wp_raw or "on-site" in wp_raw or loc_name:
            workplace = "onsite"
        else:
            workplace = "unspecified"

        pub_iso, pub_dt = normalize_iso_timestamp(j.get("publishedAt"))

        normalized.append({
            "status": "ok",
            "billable": True,
            "atsProvider": "ashby",
            "boardSlug": slug,
            "companyName": company,
            "jobId": str(j.get("id")) if j.get("id") is not None else None,
            "title": title,
            "department": dept_name,
            "departmentCategory": classify_department(dept_name, title),
            "seniorityLevel": classify_seniority(title),
            "location": loc_name,
            "workplaceType": workplace,
            "isRemote": is_remote,
            "employmentType": j.get("employmentType") or "Full-time",
            "salaryMin": s_min,
            "salaryMax": s_max,
            "salaryCurrency": s_curr,
            "salaryInterval": s_int,
            "techSignals": extract_tech_signals(full_context),
            "publishedAt": pub_iso,
            "_publishedDt": pub_dt,
            "_searchBlob": full_context.lower(),
            "jobUrl": j.get("jobUrl"),
            "applyUrl": j.get("applyUrl") or j.get("jobUrl"),
            "descriptionSnippet": plain_desc[:400] if plain_desc else None,
            "_fullPlainDesc": plain_desc[:8000] if plain_desc else None,
            "errorMessage": None,
            "extractedAt": now_iso,
        })
    return 200, normalized, None


async def fetch_lever_board(
    client: httpx.AsyncClient, slug: str, timeout_secs: float = 18.0
) -> tuple[int, list[dict[str, Any]], str | None]:
    url = f"https://api.lever.co/v0/postings/{urllib.parse.quote(slug)}?mode=json"
    resp = await client.get(url, timeout=timeout_secs, follow_redirects=True)
    if resp.status_code != 200:
        return resp.status_code, [], f"Lever returned HTTP {resp.status_code}"
    data = resp.json()
    if not isinstance(data, list):
        return 404, [], "Lever board response was not a postings list"

    company = format_company_from_slug(slug)
    now_iso = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    normalized: list[dict[str, Any]] = []
    for j in data:
        title = j.get("text")
        cats = j.get("categories") if isinstance(j.get("categories"), dict) else {}
        dept_name = cats.get("department") or cats.get("team")
        loc_name = cats.get("location")
        commitment = cats.get("commitment") or "Full-time"

        list_texts = []
        if isinstance(j.get("lists"), list):
            for lst in j["lists"]:
                if isinstance(lst, dict):
                    list_texts.append(f"{lst.get('text', '')} {html_to_plain_text(lst.get('content'))}")
        plain_desc = " ".join(
            part
            for part in [
                (j.get("descriptionPlain") or "").strip() or html_to_plain_text(j.get("description")),
                " ".join(list_texts),
                (j.get("additionalPlain") or "").strip(),
            ]
            if part
        )
        plain_desc = re.sub(r"\s+", " ", plain_desc).strip()
        full_context = f"{title or ''} {dept_name or ''} {loc_name or ''} {plain_desc}"

        s_min, s_max, s_curr, s_int = None, None, None, None
        sr = j.get("salaryRange")
        if isinstance(sr, dict) and sr.get("min") is not None and sr.get("max") is not None:
            try:
                s_min = round(float(sr["min"]), 2)
                s_max = round(float(sr["max"]), 2)
                s_curr = str(sr.get("currency") or "USD").upper()
                raw_int = str(sr.get("interval") or "").lower()
                s_int = "hour" if ("hour" in raw_int or s_max < 500) else "year"
            except (ValueError, TypeError):
                pass
        if s_min is None:
            sal_desc = j.get("salaryDescriptionPlain") or plain_desc
            s_min, s_max, s_curr, s_int = parse_salary_from_text(sal_desc)

        wp_raw = str(j.get("workplaceType") or "").lower()
        is_remote = wp_raw == "remote" or "remote" in (loc_name or "").lower()
        if is_remote:
            workplace = "remote"
        elif "hybrid" in wp_raw:
            workplace = "hybrid"
        elif "onsite" in wp_raw or "on-site" in wp_raw or loc_name:
            workplace = "onsite"
        else:
            workplace = "unspecified"

        pub_iso, pub_dt = normalize_iso_timestamp(j.get("createdAt"))

        normalized.append({
            "status": "ok",
            "billable": True,
            "atsProvider": "lever",
            "boardSlug": slug,
            "companyName": company,
            "jobId": str(j.get("id")) if j.get("id") is not None else None,
            "title": title,
            "department": dept_name,
            "departmentCategory": classify_department(dept_name, title),
            "seniorityLevel": classify_seniority(title),
            "location": loc_name,
            "workplaceType": workplace,
            "isRemote": is_remote,
            "employmentType": commitment,
            "salaryMin": s_min,
            "salaryMax": s_max,
            "salaryCurrency": s_curr,
            "salaryInterval": s_int,
            "techSignals": extract_tech_signals(full_context),
            "publishedAt": pub_iso,
            "_publishedDt": pub_dt,
            "_searchBlob": full_context.lower(),
            "jobUrl": j.get("hostedUrl"),
            "applyUrl": j.get("applyUrl") or j.get("hostedUrl"),
            "descriptionSnippet": plain_desc[:400] if plain_desc else None,
            "_fullPlainDesc": plain_desc[:8000] if plain_desc else None,
            "errorMessage": None,
            "extractedAt": now_iso,
        })
    return 200, normalized, None


async def fetch_and_filter_board(
    raw_spec: str,
    *,
    client: httpx.AsyncClient,
    max_jobs_per_board: int = 10,
    keyword_filter: list[str] | None = None,
    remote_only: bool = False,
    only_with_salary: bool = False,
    posted_within_days: int = 0,
    include_full_description: bool = False,
    timeout_secs: float = 18.0,
) -> list[dict[str, Any]]:
    now_dt = datetime.datetime.now(datetime.timezone.utc)
    now_iso = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    spec = parse_board_spec(raw_spec)

    if spec.invalid_reason:
        return [{
            "status": "board_error",
            "billable": False,
            "atsProvider": spec.provider or "unknown",
            "boardSlug": spec.slug or spec.raw,
            "companyName": format_company_from_slug(spec.slug or "Unknown"),
            "jobId": None,
            "title": None,
            "department": None,
            "departmentCategory": None,
            "seniorityLevel": None,
            "location": None,
            "workplaceType": None,
            "isRemote": False,
            "employmentType": None,
            "salaryMin": None,
            "salaryMax": None,
            "salaryCurrency": None,
            "salaryInterval": None,
            "techSignals": [],
            "publishedAt": None,
            "jobUrl": None,
            "applyUrl": None,
            "descriptionSnippet": None,
            "descriptionText": None,
            "errorMessage": spec.invalid_reason,
            "extractedAt": now_iso,
        }]

    jobs: list[dict[str, Any]] = []
    detected_provider = spec.provider or "unknown"
    err_msg: str | None = None

    try:
        if spec.provider == "greenhouse":
            code, jobs, err_msg = await fetch_greenhouse_board(client, spec.slug, timeout_secs)
        elif spec.provider == "ashby":
            code, jobs, err_msg = await fetch_ashby_board(client, spec.slug, timeout_secs)
        elif spec.provider == "lever":
            code, jobs, err_msg = await fetch_lever_board(client, spec.slug, timeout_secs)
        else:
            # Bare slug: probe Greenhouse, Ashby, and Lever concurrently!
            gh_res, ash_res, lv_res = await asyncio.gather(
                fetch_greenhouse_board(client, spec.slug, timeout_secs),
                fetch_ashby_board(client, spec.slug, timeout_secs),
                fetch_lever_board(client, spec.slug, timeout_secs),
                return_exceptions=True,
            )
            code = 404
            for prov_name, res in (("greenhouse", gh_res), ("ashby", ash_res), ("lever", lv_res)):
                if isinstance(res, tuple) and res[0] == 200:
                    code, jobs, err_msg = res
                    detected_provider = prov_name
                    # Prefer a board that actively has >0 jobs
                    if len(jobs) > 0:
                        break
            if code != 200:
                err_msg = f"No public Greenhouse, Ashby, or Lever board found for slug '{spec.slug}'"
    except Exception as exc:
        code = 500
        err_msg = f"Fetch error: {type(exc).__name__}: {str(exc)[:160]}"

    if code != 200:
        return [{
            "status": "board_not_found" if code == 404 else "board_error",
            "billable": False,
            "atsProvider": detected_provider,
            "boardSlug": spec.slug,
            "companyName": format_company_from_slug(spec.slug),
            "jobId": None,
            "title": None,
            "department": None,
            "departmentCategory": None,
            "seniorityLevel": None,
            "location": None,
            "workplaceType": None,
            "isRemote": False,
            "employmentType": None,
            "salaryMin": None,
            "salaryMax": None,
            "salaryCurrency": None,
            "salaryInterval": None,
            "techSignals": [],
            "publishedAt": None,
            "jobUrl": None,
            "applyUrl": None,
            "descriptionSnippet": None,
            "descriptionText": None,
            "errorMessage": err_msg,
            "extractedAt": now_iso,
        }]

    # Sort newest first when timestamp exists
    jobs.sort(
        key=lambda x: x.get("publishedAt") or "",
        reverse=True,
    )

    kw_lows = [k.strip().lower() for k in (keyword_filter or []) if k.strip()]
    cutoff_dt = (
        now_dt - datetime.timedelta(days=posted_within_days)
        if posted_within_days > 0
        else None
    )

    filtered: list[dict[str, Any]] = []
    for item in jobs:
        if remote_only and not item.get("isRemote"):
            continue
        if only_with_salary and item.get("salaryMin") is None:
            continue
        if cutoff_dt is not None:
            p_dt = item.get("_publishedDt")
            if p_dt is not None and p_dt < cutoff_dt:
                continue
        if kw_lows:
            blob = item.get("_searchBlob", "")
            if not any(kw in blob for kw in kw_lows):
                continue

        full_plain = item.pop("_fullPlainDesc", None)
        item.pop("_publishedDt", None)
        item.pop("_searchBlob", None)
        item["descriptionText"] = full_plain if include_full_description else None
        filtered.append(item)

        if max_jobs_per_board > 0 and len(filtered) >= max_jobs_per_board:
            break

    return filtered
