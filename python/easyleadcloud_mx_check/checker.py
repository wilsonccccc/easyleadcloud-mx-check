"""Zero-dependency DNS MX, SPF & DMARC verifier using DNS-over-HTTPS (Google + Cloudflare fallback)."""
from __future__ import annotations

import json
import re
import urllib.parse
import urllib.request
from typing import Any

DOMAIN_RE = re.compile(r"^[a-z0-9.-]+\.[a-z]{2,}$")
DOH_ENDPOINTS = (
    "https://dns.google/resolve",
    "https://cloudflare-dns.com/dns-query",
)


def normalize_domain(raw_input: str) -> str:
    raw = str(raw_input or "").strip().lower()
    if not raw:
        return ""
    if "@" in raw:
        raw = raw.rsplit("@", 1)[-1]
    if raw.startswith(("http://", "https://")):
        parsed = urllib.parse.urlparse(raw)
        raw = parsed.hostname or ""
    else:
        raw = raw.split("/", 1)[0]
    raw = raw.split(":", 1)[0].rstrip(".")
    if raw.startswith("www."):
        raw = raw[4:]
    return raw if DOMAIN_RE.match(raw) else ""


def _doh_query(name: str, qtype: str, timeout: float = 6.0) -> list[str]:
    for endpoint in DOH_ENDPOINTS:
        url = f"{endpoint}?name={urllib.parse.quote(name)}&type={urllib.parse.quote(qtype)}"
        req = urllib.request.Request(url, headers={"Accept": "application/dns-json", "User-Agent": "easyleadcloud-mx-check/1.0"})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="ignore"))
                answers = data.get("Answer") or []
                return [str(a.get("data", "")).strip() for a in answers if a.get("data")]
        except Exception:
            continue
    return []


def check_domain(raw_input: str) -> dict[str, Any]:
    domain = normalize_domain(raw_input)
    if not domain:
        return {
            "input": str(raw_input),
            "domain": "",
            "valid_domain": False,
            "mx_valid": False,
            "mx_records": [],
            "has_spf": False,
            "spf_record": "",
            "has_dmarc": False,
            "dmarc_record": "",
            "deliverability_hint": "invalid_domain",
            "web_checker": "https://easyleadcloud.com/tools/mx-email-checker",
        }

    mx_raw = _doh_query(domain, "MX")
    mx_records: list[dict[str, Any]] = []
    for entry in mx_raw:
        parts = entry.split(None, 1)
        if len(parts) == 2 and parts[0].isdigit():
            mx_records.append({"priority": int(parts[0]), "exchange": parts[1].rstrip(".")})
        elif entry:
            mx_records.append({"priority": 0, "exchange": entry.rstrip(".")})
    mx_records.sort(key=lambda r: r["priority"])

    txt_raw = [t.strip('"').replace('" "', "") for t in _doh_query(domain, "TXT")]
    spf = next((t for t in txt_raw if t.lower().startswith("v=spf1")), "")

    dmarc_raw = [t.strip('"').replace('" "', "") for t in _doh_query(f"_dmarc.{domain}", "TXT")]
    dmarc = next((t for t in dmarc_raw if t.lower().startswith("v=dmarc1")), "")

    mx_valid = bool(mx_records) and not all(r["exchange"] in ("", ".") for r in mx_records)
    if mx_valid and spf and dmarc:
        hint = "ready_mx_spf_dmarc"
    elif mx_valid and (spf or dmarc):
        hint = "mx_ok_partial_auth"
    elif mx_valid:
        hint = "mx_ok_missing_spf_dmarc"
    else:
        hint = "no_mx"

    return {
        "input": str(raw_input),
        "domain": domain,
        "valid_domain": True,
        "mx_valid": mx_valid,
        "mx_records": mx_records,
        "has_spf": bool(spf),
        "spf_record": spf,
        "has_dmarc": bool(dmarc),
        "dmarc_record": dmarc,
        "deliverability_hint": hint,
        "web_checker": "https://easyleadcloud.com/tools/mx-email-checker",
    }
