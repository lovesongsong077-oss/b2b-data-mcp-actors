from __future__ import annotations

import asyncio
import re
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

import httpx
from bs4 import BeautifulSoup

DEFAULT_STORES = ["allbirds.com"]


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def normalize_store_url(raw: str) -> tuple[str, str]:
    """Return (base_url, store_domain) for a Shopify storefront URL or bare domain."""
    text = raw.strip()
    if not text:
        return "", ""
    if not re.match(r"^https?://", text, flags=re.IGNORECASE):
        text = f"https://{text}"
    parsed = urlparse(text)
    host = (parsed.netloc or parsed.path.split("/")[0]).strip().lower()
    host = host.rstrip(".")
    if not host or "." not in host:
        return "", ""
    scheme = parsed.scheme.lower() if parsed.scheme in ("http", "https") else "https"
    return f"{scheme}://{host}", host


def _safe_float(value: Any) -> float | None:
    if value is None or value == "":
        return None
    try:
        num = float(str(value).replace(",", "").strip())
        return round(num, 2)
    except (TypeError, ValueError):
        return None


def strip_html(html: str | None, max_len: int = 800) -> str:
    if not html:
        return ""
    text = BeautifulSoup(html, "html.parser").get_text(" ", strip=True)
    text = re.sub(r"\s+", " ", text).strip()
    return text[:max_len]


def _normalize_tags(raw_tags: Any) -> list[str]:
    if isinstance(raw_tags, list):
        return [str(t).strip() for t in raw_tags if str(t).strip()]
    if isinstance(raw_tags, str):
        return [t.strip() for t in raw_tags.split(",") if t.strip()]
    return []


async def _get_json_with_retry(
    client: httpx.AsyncClient,
    url: str,
    timeout_secs: float,
    max_retries: int = 2,
) -> tuple[int | None, Any | None, str | None]:
    last_err: str | None = None
    for attempt in range(max_retries + 1):
        try:
            resp = await client.get(url, timeout=timeout_secs, follow_redirects=True)
            if resp.status_code == 429 or resp.status_code >= 500:
                last_err = f"HTTP_{resp.status_code}"
                if attempt < max_retries:
                    await asyncio.sleep(0.8 * (attempt + 1))
                    continue
                return resp.status_code, None, last_err
            if resp.status_code != 200:
                return resp.status_code, None, f"HTTP_{resp.status_code}"
            try:
                return 200, resp.json(), None
            except ValueError:
                return 200, None, "INVALID_JSON_NOT_SHOPIFY"
        except httpx.TimeoutException:
            last_err = "TIMEOUT"
            if attempt < max_retries:
                await asyncio.sleep(0.6 * (attempt + 1))
        except httpx.HTTPError as exc:
            last_err = f"HTTP_ERROR:{type(exc).__name__}"
            if attempt < max_retries:
                await asyncio.sleep(0.6 * (attempt + 1))
    return None, None, last_err or "UNKNOWN_ERROR"


def parse_shopify_product(
    raw_prod: dict[str, Any],
    *,
    base_url: str,
    store_domain: str,
    currency: str,
    include_variants: bool,
    scraped_at: str,
) -> dict[str, Any]:
    product_id = int(raw_prod.get("id") or 0)
    handle = str(raw_prod.get("handle") or "").strip()
    title = str(raw_prod.get("title") or "").strip()
    vendor = str(raw_prod.get("vendor") or "").strip()
    product_type = str(raw_prod.get("product_type") or "").strip()
    tags = _normalize_tags(raw_prod.get("tags"))

    raw_variants = raw_prod.get("variants") or []
    prices: list[float] = []
    compare_prices: list[float] = []
    available_count = 0
    variants_out: list[dict[str, Any]] = []

    for v in raw_variants:
        if not isinstance(v, dict):
            continue
        p = _safe_float(v.get("price"))
        cap = _safe_float(v.get("compare_at_price"))
        avail = bool(v.get("available")) if v.get("available") is not None else True
        if p is not None:
            prices.append(p)
        if cap is not None and cap > 0:
            compare_prices.append(cap)
        if avail:
            available_count += 1
        if include_variants:
            variants_out.append(
                {
                    "variantId": v.get("id"),
                    "title": str(v.get("title") or ""),
                    "sku": str(v.get("sku") or ""),
                    "price": p,
                    "compareAtPrice": cap,
                    "available": avail,
                    "grams": v.get("grams"),
                }
            )

    min_price = min(prices) if prices else 0.0
    max_price = max(prices) if prices else 0.0
    compare_at = max(compare_prices) if compare_prices else None
    discount_pct = 0.0
    if compare_at and compare_at > min_price and compare_at > 0:
        discount_pct = round(((compare_at - min_price) / compare_at) * 100.0, 1)

    images = raw_prod.get("images") or []
    primary_image: str | None = None
    if images and isinstance(images[0], dict):
        primary_image = images[0].get("src")

    product_url = f"{base_url}/products/{handle}" if handle else base_url

    return {
        "storeDomain": store_domain,
        "productId": product_id,
        "handle": handle,
        "title": title,
        "vendor": vendor,
        "productType": product_type,
        "productUrl": product_url,
        "currency": currency,
        "minPrice": min_price,
        "maxPrice": max_price,
        "compareAtPrice": compare_at,
        "discountPct": discount_pct,
        "inStock": available_count > 0 if raw_variants else True,
        "availableVariantCount": available_count,
        "variantCount": len(raw_variants),
        "diffStatus": "baseline",
        "previousPrice": None,
        "priceDelta": None,
        "priceDeltaPct": None,
        "previousInStock": None,
        "tags": tags,
        "primaryImage": primary_image,
        "descriptionText": strip_html(raw_prod.get("body_html")),
        "createdAt": raw_prod.get("created_at"),
        "updatedAt": raw_prod.get("updated_at"),
        "publishedAt": raw_prod.get("published_at"),
        "variants": variants_out if include_variants else [],
        "status": "ok",
        "billable": True,
        "errorCode": None,
        "scrapedAt": scraped_at,
    }


def apply_diff(
    record: dict[str, Any],
    prev_map: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    """Compare a live product record against prior snapshot map keyed by 'domain::productId'."""
    if not prev_map:
        record["diffStatus"] = "baseline"
        return record

    key = f"{record['storeDomain']}::{record['productId']}"
    prev = prev_map.get(key)
    if prev is None:
        record["diffStatus"] = "new"
        return record

    prev_price = _safe_float(prev.get("minPrice"))
    prev_stock = prev.get("inStock")
    curr_price = record["minPrice"]
    curr_stock = record["inStock"]

    record["previousPrice"] = prev_price
    record["previousInStock"] = bool(prev_stock) if prev_stock is not None else None

    flags: list[str] = []
    if prev_price is not None and abs(curr_price - prev_price) >= 0.01:
        delta = round(curr_price - prev_price, 2)
        record["priceDelta"] = delta
        record["priceDeltaPct"] = (
            round((delta / prev_price) * 100.0, 2) if prev_price > 0 else None
        )
        flags.append("price_drop" if delta < 0 else "price_increase")
    else:
        record["priceDelta"] = 0.0
        record["priceDeltaPct"] = 0.0

    if prev_stock is not None and bool(prev_stock) != bool(curr_stock):
        flags.append("restocked" if curr_stock else "out_of_stock")

    record["diffStatus"] = "_and_".join(flags) if flags else "unchanged"
    return record


def build_snapshot_entry(record: dict[str, Any]) -> dict[str, Any]:
    return {
        "storeDomain": record["storeDomain"],
        "productId": record["productId"],
        "handle": record["handle"],
        "title": record["title"],
        "productUrl": record["productUrl"],
        "minPrice": record["minPrice"],
        "inStock": record["inStock"],
        "scrapedAt": record["scrapedAt"],
    }


def index_previous_snapshot(items: list[Any]) -> dict[str, dict[str, Any]]:
    idx: dict[str, dict[str, Any]] = {}
    for item in items:
        if not isinstance(item, dict):
            continue
        dom = str(item.get("storeDomain") or "").strip().lower()
        pid = item.get("productId")
        if dom and pid is not None:
            idx[f"{dom}::{int(pid)}"] = item
    return idx


def matches_filters(
    record: dict[str, Any],
    *,
    in_stock_only: bool,
    min_price: float | None,
    max_price: float | None,
    keyword_filter: str,
    vendor_filter: str,
    product_type_filter: str,
) -> bool:
    if in_stock_only and not record["inStock"]:
        return False
    if min_price is not None and record["minPrice"] < min_price:
        return False
    if max_price is not None and record["minPrice"] > max_price:
        return False
    if vendor_filter and vendor_filter not in record["vendor"].lower():
        return False
    if product_type_filter and product_type_filter not in record["productType"].lower():
        return False
    if keyword_filter:
        haystack = " ".join(
            [
                record["title"],
                record["vendor"],
                record["productType"],
                " ".join(record["tags"]),
            ]
        ).lower()
        if keyword_filter not in haystack:
            return False
    return True


async def fetch_store_products(
    raw_store_url: str,
    *,
    client: httpx.AsyncClient,
    collection_handle: str,
    max_products: int,
    in_stock_only: bool,
    min_price: float | None,
    max_price: float | None,
    keyword_filter: str,
    vendor_filter: str,
    product_type_filter: str,
    include_variants: bool,
    prev_map: dict[str, dict[str, Any]],
    only_changes: bool,
    timeout_secs: float,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, Any] | None]:
    """
    Returns (emitted_records, snapshot_entries, error_record_or_none).
    """
    scraped_at = utc_now_iso()
    base_url, store_domain = normalize_store_url(raw_store_url)
    if not base_url:
        return (
            [],
            [],
            {
                "storeDomain": raw_store_url.strip(),
                "productId": 0,
                "handle": "",
                "title": "",
                "vendor": "",
                "productType": "",
                "productUrl": raw_store_url.strip(),
                "currency": "USD",
                "minPrice": 0.0,
                "maxPrice": 0.0,
                "compareAtPrice": None,
                "discountPct": 0.0,
                "inStock": False,
                "availableVariantCount": 0,
                "variantCount": 0,
                "diffStatus": "error",
                "previousPrice": None,
                "priceDelta": None,
                "priceDeltaPct": None,
                "previousInStock": None,
                "tags": [],
                "primaryImage": None,
                "descriptionText": "",
                "createdAt": None,
                "updatedAt": None,
                "publishedAt": None,
                "variants": [],
                "status": "error",
                "billable": False,
                "errorCode": "INVALID_STORE_URL",
                "scrapedAt": scraped_at,
            },
        )

    # Best-effort store currency lookup from /meta.json
    currency = "USD"
    status_meta, meta_json, _ = await _get_json_with_retry(
        client, f"{base_url}/meta.json", timeout_secs=min(8.0, timeout_secs), max_retries=0
    )
    if status_meta == 200 and isinstance(meta_json, dict) and meta_json.get("currency"):
        currency = str(meta_json["currency"]).upper()

    emitted: list[dict[str, Any]] = []
    snapshot_entries: list[dict[str, Any]] = []
    seen_ids: set[int] = set()

    coll = collection_handle.strip().strip("/")
    path_prefix = (
        f"/collections/{coll}/products.json" if coll else "/products.json"
    )

    page = 1
    max_pages = min(40, max(2, (max_products // 250) + 4))
    has_filters = any(
        [
            in_stock_only,
            min_price is not None,
            max_price is not None,
            bool(keyword_filter),
            bool(vendor_filter),
            bool(product_type_filter),
            only_changes and bool(prev_map),
        ]
    )

    while page <= max_pages and len(emitted) < max_products:
        page_limit = 250 if has_filters or max_products > 50 else min(250, max(50, max_products * 2))
        url = f"{base_url}{path_prefix}?limit={page_limit}&page={page}"
        status_code, payload, err = await _get_json_with_retry(
            client, url, timeout_secs=timeout_secs
        )
        if status_code != 200 or not isinstance(payload, dict) or "products" not in payload:
            if page == 1:
                return (
                    [],
                    [],
                    {
                        "storeDomain": store_domain,
                        "productId": 0,
                        "handle": "",
                        "title": "",
                        "vendor": "",
                        "productType": "",
                        "productUrl": base_url,
                        "currency": currency,
                        "minPrice": 0.0,
                        "maxPrice": 0.0,
                        "compareAtPrice": None,
                        "discountPct": 0.0,
                        "inStock": False,
                        "availableVariantCount": 0,
                        "variantCount": 0,
                        "diffStatus": "error",
                        "previousPrice": None,
                        "priceDelta": None,
                        "priceDeltaPct": None,
                        "previousInStock": None,
                        "tags": [],
                        "primaryImage": None,
                        "descriptionText": "",
                        "createdAt": None,
                        "updatedAt": None,
                        "publishedAt": None,
                        "variants": [],
                        "status": "error",
                        "billable": False,
                        "errorCode": err or "SHOPIFY_ENDPOINT_UNAVAILABLE",
                        "scrapedAt": scraped_at,
                    },
                )
            break

        raw_products = payload.get("products") or []
        if not raw_products:
            break

        for rp in raw_products:
            if not isinstance(rp, dict):
                continue
            record = parse_shopify_product(
                rp,
                base_url=base_url,
                store_domain=store_domain,
                currency=currency,
                include_variants=include_variants,
                scraped_at=scraped_at,
            )
            pid = record["productId"]
            if pid in seen_ids:
                continue
            seen_ids.add(pid)
            snapshot_entries.append(build_snapshot_entry(record))

            if prev_map:
                apply_diff(record, prev_map)

            if only_changes and prev_map and record["diffStatus"] == "unchanged":
                continue

            if not matches_filters(
                record,
                in_stock_only=in_stock_only,
                min_price=min_price,
                max_price=max_price,
                keyword_filter=keyword_filter,
                vendor_filter=vendor_filter,
                product_type_filter=product_type_filter,
            ):
                continue

            emitted.append(record)
            if len(emitted) >= max_products:
                break

        if len(raw_products) < page_limit:
            break
        page += 1

    # Detect removed products for this store if a prior snapshot was supplied and we scanned cleanly
    if prev_map and len(emitted) < max_products and not coll:
        prefix = f"{store_domain}::"
        for key, prev in prev_map.items():
            if not key.startswith(prefix):
                continue
            pid = int(prev.get("productId") or 0)
            if pid and pid not in seen_ids:
                emitted.append(
                    {
                        "storeDomain": store_domain,
                        "productId": pid,
                        "handle": str(prev.get("handle") or ""),
                        "title": str(prev.get("title") or ""),
                        "vendor": "",
                        "productType": "",
                        "productUrl": str(prev.get("productUrl") or base_url),
                        "currency": currency,
                        "minPrice": 0.0,
                        "maxPrice": 0.0,
                        "compareAtPrice": None,
                        "discountPct": 0.0,
                        "inStock": False,
                        "availableVariantCount": 0,
                        "variantCount": 0,
                        "diffStatus": "removed",
                        "previousPrice": _safe_float(prev.get("minPrice")),
                        "priceDelta": None,
                        "priceDeltaPct": None,
                        "previousInStock": prev.get("inStock"),
                        "tags": [],
                        "primaryImage": None,
                        "descriptionText": "",
                        "createdAt": None,
                        "updatedAt": None,
                        "publishedAt": None,
                        "variants": [],
                        "status": "ok",
                        "billable": True,
                        "errorCode": None,
                        "scrapedAt": scraped_at,
                    }
                )
                if len(emitted) >= max_products:
                    break

    return emitted, snapshot_entries, None
