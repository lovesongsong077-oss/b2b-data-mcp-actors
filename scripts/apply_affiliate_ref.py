#!/usr/bin/env python3
"""
1-command Apify Affiliate (`?fpr=<CODE>`) link injector for Rank #2.

Once Muse registers on Apify Affiliate (FirstPromoter) and gets the referral code
(e.g. `lafa800` or `b2bmcp`), run:

  python3 scripts/apply_affiliate_ref.py --fpr YOUR_FPR_CODE --dry-run
  python3 scripts/apply_affiliate_ref.py --fpr YOUR_FPR_CODE

It appends `?fpr=YOUR_FPR_CODE` to all `https://apify.com/lafa800/...` links in
README.md, docs/index.html, llms.txt, docs/llms.txt, and n8n-templates/*.json
without modifying MCP endpoints (`https://mcp.apify.com...`) or Apify API URLs
(`https://api.apify.com...`).
"""

from __future__ import annotations

import argparse
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TARGET_FILES = [
    ROOT / "README.md",
    ROOT / "llms.txt",
    ROOT / "docs" / "llms.txt",
    ROOT / "docs" / "index.html",
    *sorted((ROOT / "n8n-templates").glob("*.json")),
    ROOT / "mcp-configs" / "mcp_directory_submission.md",
]

APIFY_STORE_URL_RE = re.compile(
    r"(https://apify\.com/lafa800/[a-z0-9-]+(?:/examples/[a-z0-9-]+)?)(?:\?fpr=[A-Za-z0-9_-]+)?"
)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--fpr", required=True, help="FirstPromoter referral code (e.g. lafa800)")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    code = re.sub(r"[^A-Za-z0-9_-]", "", args.fpr)
    if not code:
        raise SystemExit("Invalid --fpr code.")

    total_replacements = 0
    for path in TARGET_FILES:
        if not path.is_file():
            continue
        original = path.read_text(encoding="utf-8")
        updated, count = APIFY_STORE_URL_RE.subn(rf"\1?fpr={code}", original)
        if count > 0:
            total_replacements += count
            mode = "DRY-RUN" if args.dry_run else "UPDATED"
            print(f"[{mode}] {path.relative_to(ROOT)}: {count} Apify Store link(s)")
            if not args.dry_run:
                path.write_text(updated, encoding="utf-8")

    print(f"Total links tagged with ?fpr={code}: {total_replacements}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
