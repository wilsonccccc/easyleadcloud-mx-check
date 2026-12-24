from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .checker import check_domain


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="elc-mx-check",
        description="Free DNS MX, SPF & DMARC verifier — https://easyleadcloud.com/tools/mx-email-checker",
    )
    ap.add_argument("targets", nargs="*", help="Domains or email addresses to verify")
    ap.add_argument("--file", type=Path, help="Optional text file with one domain/email per line")
    ap.add_argument("--json", action="store_true", help="Output structured JSON")
    args = ap.parse_args(argv)

    items = list(args.targets)
    if args.file and args.file.exists():
        for line in args.file.read_text(encoding="utf-8", errors="ignore").splitlines():
            s = line.strip()
            if s and not s.startswith("#"):
                items.append(s)

    if not items:
        ap.print_help()
        return 1

    results = [check_domain(x) for x in items]
    if args.json:
        print(json.dumps(results[0] if len(results) == 1 else results, indent=2))
    else:
        for r in results:
            badge = "PASS" if r["mx_valid"] else "FAIL"
            mx_host = r["mx_records"][0]["exchange"] if r["mx_records"] else "-"
            print(
                f"[{badge}] {r['domain'] or r['input']} | MX={len(r['mx_records'])} ({mx_host}) "
                f"| SPF={'yes' if r['has_spf'] else 'no'} | DMARC={'yes' if r['has_dmarc'] else 'no'} "
                f"| {r['deliverability_hint']}"
            )
        print("\nBrowser checker: https://easyleadcloud.com/tools/mx-email-checker")

    return 0 if any(r["mx_valid"] for r in results) else 2


if __name__ == "__main__":
    sys.exit(main())
