from __future__ import annotations

import asyncio
import time
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx

EFTS_SEARCH_URL = "https://efts.sec.gov/LATEST/search-index"
ARCHIVE_BASE_URL = "https://www.sec.gov/Archives/edgar/data"

POOLED_FUND_KEYWORDS = (
    "pooled investment",
    "hedge fund",
    "private equity fund",
    "venture capital fund",
    "other investment fund",
    "real estate investment trust",
    "reit",
)

HIGH_SIGNAL_INDUSTRIES = (
    "technology",
    "computers",
    "telecommunications",
    "biotechnology",
    "health care",
    "pharmaceuticals",
    "commercial",
    "industrial",
    "energy",
    "retailing",
    "manufacturing",
)


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def resolve_date_range(
    *,
    days_back: int,
    start_date: str,
    end_date: str,
) -> tuple[str, str]:
    today = datetime.now(timezone.utc).date()
    end_str = end_date.strip() if end_date.strip() else today.isoformat()
    if start_date.strip():
        start_str = start_date.strip()
    else:
        start_str = (today - timedelta(days=max(1, days_back))).isoformat()
    return start_str, end_str


class RateLimiter:
    """Simple async spacing limiter keeping requests strictly below SEC fair-access cap (5 req/s)."""

    def __init__(self, rate_per_sec: float = 5.0) -> None:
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


def compute_lead_score(record: dict[str, Any]) -> int:
    score = 20
    if not record["isPooledInvestmentFund"]:
        score += 25
    ind = record["industryGroup"].lower()
    if any(k in ind for k in HIGH_SIGNAL_INDUSTRIES):
        score += 15
    sold = record.get("totalAmountSoldUsd") or 0
    offering = record.get("totalOfferingAmountUsd") or 0
    if sold >= 500_000:
        score += 15
    elif sold > 0 or offering >= 500_000:
        score += 8
    if record.get("executives"):
        score += 10
    if record.get("phone"):
        score += 5
    if not record.get("isAmendment"):
        score += 5
    year_str = record.get("yearOfInc") or ""
    if year_str.isdigit() and int(year_str) >= 2020:
        score += 5
    return min(100, max(0, score))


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

    street = _text(addr, "street1")
    city = _text(addr, "city")
    state = _text(addr, "stateOrCountry")
    zip_code = _text(addr, "zipCode")

    # Industry & pooled fund detection
    industry_group = _text(offering, "industryGroup/industryGroupType", "Other")
    inv_fund_type = _text(offering, "industryGroup/investmentFundInfo/investmentFundType")
    if inv_fund_type:
        industry_display = f"{industry_group} ({inv_fund_type})"
    else:
        industry_display = industry_group

    is_pooled_fund = bool(inv_fund_type) or any(
        kw in industry_display.lower() for kw in POOLED_FUND_KEYWORDS
    )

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

    # Executives / related persons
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
                        "roles": roles,
                        "clarification": clar or None,
                        "city": p_city or None,
                        "state": p_state or None,
                    }
                )

    primary_exec: str | None = None
    if executives:
        first = executives[0]
        role_txt = ", ".join(first["roles"]) if first["roles"] else "Related Person"
        primary_exec = f"{first['name']} ({role_txt})"

    record: dict[str, Any] = {
        "entityName": entity_name,
        "cik": cik.zfill(10) if cik.isdigit() else cik,
        "accessionNumber": accession_number,
        "filingType": submission_type,
        "isAmendment": is_amendment,
        "fileDate": fallback_file_date,
        "dateOfFirstSale": date_of_first_sale,
        "industryGroup": industry_display,
        "isPooledInvestmentFund": is_pooled_fund,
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
        "executives": executives,
        "leadScore": 0,
        "filingUrl": filing_url,
        "xmlUrl": xml_url,
        "status": "ok",
        "billable": True,
        "extractedAt": extracted_at,
    }
    record["leadScore"] = compute_lead_score(record)
    return record


def matches_lead_filters(
    record: dict[str, Any],
    *,
    exclude_pooled_funds: bool,
    industry_groups: list[str],
    states: list[str],
    min_offering_usd: float | None,
    min_sold_usd: float | None,
) -> bool:
    if exclude_pooled_funds and record["isPooledInvestmentFund"]:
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
    return True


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
