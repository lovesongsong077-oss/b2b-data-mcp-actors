#!/usr/bin/env python3
"""Standalone daily Apify Store metrics collector for GitHub Actions."""

from __future__ import annotations

import csv
import json
import os
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CSV_PATH = ROOT / "ops" / "experiment_log.csv"
STATUS_PATH = ROOT / "ops" / "latest_status.json"
API_BASE = "https://api.apify.com/v2"

ACTORS = [
    ("SKU-1", "b2b-domain-contact-tech-verifier"),
    ("SKU-3", "b2b-ats-buying-intent-jobs"),
    ("SKU-4", "shopify-catalog-price-diff-monitor"),
    ("SKU-5", "geo-ai-search-readiness-auditor"),
    ("SKU-6", "us-form-d-funding-leads"),
]

HEADERS = [
    "date_utc", "sku", "actor_slug", "is_public", "is_listed",
    "days_since_launch", "total_users", "u7", "u30", "runs_total",
    "runs_30d_total", "runs_30d_succeeded", "runs_30d_failed",
    "fail_rate_30d_pct", "review_count", "review_rating",
    "pricing_model", "signal", "action_note",
]


def fetch_json(url: str, token: str) -> dict | None:
    req = urllib.request.Request(url)
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=25) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return None
        raise


def evaluate(days_live: int, u30: int, fail_pct: float, is_public: bool) -> tuple[str, str]:
    if not is_public:
        return "PENDING", "Not yet public"
    if fail_pct > 5.0:
        return "RED", f"Failure rate {fail_pct:.2f}% > 5% SLA"
    if days_live >= 14:
        if u30 >= 15 and fail_pct < 1.0:
            return "GREEN", f"Day {days_live}: u30={u30}, fail={fail_pct:.2f}% — scale"
        if u30 >= 5:
            return "YELLOW", f"Day {days_live}: u30={u30} — iterate SEO/MCP"
        return "RED", f"Day {days_live}: u30={u30} < 5 — trigger Day-14 stop-loss review"
    if days_live >= 7 and u30 < 3:
        return "RED", f"Day {days_live}: u30={u30} < 3 — boost external traffic"
    return ("GREEN" if u30 >= 5 else "YELLOW"), f"Day {days_live}: u30={u30}"


def main() -> int:
    token = os.environ.get("APIFY_TOKEN", "").strip()
    username = os.environ.get("APIFY_USERNAME", "lafa800").strip()
    if not username and token:
        me = fetch_json(f"{API_BASE}/users/me", token)
        if me:
            username = me.get("data", {}).get("username", "")
    if not username:
        print("APIFY_USERNAME is not configured yet.", file=sys.stderr)
        return 2

    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    today_dt = datetime.strptime(today, "%Y-%m-%d").replace(tzinfo=timezone.utc)
    rows_new = []
    red_alerts = []

    for sku, name in ACTORS:
        payload = fetch_json(f"{API_BASE}/acts/{username}~{name}", token)
        if not payload:
            print(f"WARN: {username}/{name} returned 404")
            continue
        d = payload["data"]
        st = d.get("stats") or {}
        pub = st.get("publicActorRunStats30Days") or {}
        r_tot = int(pub.get("TOTAL") or 0)
        r_ok = int(pub.get("SUCCEEDED") or 0)
        r_fail = int(pub.get("FAILED") or 0)
        fail_pct = round((r_fail / r_tot) * 100.0, 2) if r_tot > 0 else 0.0
        launch_str = (d.get("listedAt") or d.get("createdAt") or today)[:10]
        days_live = max(0, (today_dt - datetime.strptime(launch_str, "%Y-%m-%d").replace(tzinfo=timezone.utc)).days)
        u30 = int(st.get("totalUsers30Days") or 0)
        is_pub = bool(d.get("isPublic"))
        pis = d.get("pricingInfos") or []
        pmodel = pis[-1].get("pricingModel", "FREE") if pis else "FREE"
        sig, note = evaluate(days_live, u30, fail_pct, is_pub)
        if sig == "RED":
            red_alerts.append(f"{sku} ({username}/{name}): {note}")
        rows_new.append({
            "date_utc": today,
            "sku": sku,
            "actor_slug": f"{username}/{name}",
            "is_public": is_pub,
            "is_listed": "" if d.get("isListed") is None else d.get("isListed"),
            "days_since_launch": days_live,
            "total_users": int(st.get("totalUsers") or 0),
            "u7": int(st.get("totalUsers7Days") or 0),
            "u30": u30,
            "runs_total": int(st.get("totalRuns") or 0),
            "runs_30d_total": r_tot,
            "runs_30d_succeeded": r_ok,
            "runs_30d_failed": r_fail,
            "fail_rate_30d_pct": fail_pct,
            "review_count": int(st.get("actorReviewCount") or 0),
            "review_rating": round(float(st.get("actorReviewRating") or 0.0), 2),
            "pricing_model": pmodel,
            "signal": sig,
            "action_note": note,
        })

    CSV_PATH.parent.mkdir(parents=True, exist_ok=True)
    existing = []
    if CSV_PATH.is_file():
        with CSV_PATH.open("r", encoding="utf-8", newline="") as f:
            existing = list(csv.DictReader(f))
    keys = {(r["date_utc"], r["actor_slug"]) for r in rows_new}
    merged = [r for r in existing if (r.get("date_utc"), r.get("actor_slug")) not in keys]
    merged.extend({k: str(v) for k, v in r.items()} for r in rows_new)
    with CSV_PATH.open("w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=HEADERS)
        w.writeheader()
        w.writerows(merged)

    STATUS_PATH.write_text(json.dumps({
        "updatedAtUtc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "actors": rows_new,
        "redAlerts": red_alerts,
    }, indent=2), encoding="utf-8")

    for r in rows_new:
        print(f"[{r['signal']}] {r['sku']}: u30={r['u30']}, runs30d={r['runs_30d_total']}, fail={r['fail_rate_30d_pct']}% ({r['action_note']})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
