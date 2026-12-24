import dns from "node:dns/promises";

const DOH_ENDPOINTS = [
  "https://dns.google/resolve",
  "https://cloudflare-dns.com/dns-query",
];

/**
 * Normalize an email address, URL, or raw hostname into a clean root/target domain.
 */
export function normalizeDomain(input) {
  let raw = String(input || "").trim().toLowerCase();
  if (!raw) return "";
  if (raw.includes("@")) {
    raw = raw.split("@").pop() || "";
  }
  if (raw.startsWith("http://") || raw.startsWith("https://")) {
    try {
      raw = new URL(raw).hostname;
    } catch {
      raw = raw.replace(/^https?:\/\//, "").split("/")[0];
    }
  } else {
    raw = raw.split("/")[0];
  }
  raw = raw.split(":")[0].replace(/\.$/, "");
  if (raw.startsWith("www.")) raw = raw.slice(4);
  if (!/^[a-z0-9.-]+\.[a-z]{2,}$/.test(raw)) return "";
  return raw;
}

async function dohQuery(name, type, timeoutMs = 6000) {
  for (const base of DOH_ENDPOINTS) {
    const url = `${base}?name=${encodeURIComponent(name)}&type=${encodeURIComponent(type)}`;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const resp = await fetch(url, {
        headers: {
          Accept: "application/dns-json",
          "User-Agent": "easyleadcloud-mx-check/1.0",
        },
        signal: controller.signal,
      });
      if (!resp.ok) continue;
      const data = await resp.json();
      const answers = Array.isArray(data?.Answer) ? data.Answer : [];
      return answers.map((a) => String(a?.data || "").trim()).filter(Boolean);
    } catch {
      continue;
    } finally {
      clearTimeout(timer);
    }
  }
  return null;
}

function parseDohTxt(entries) {
  return (entries || []).map((t) => t.replace(/^"|"$/g, "").replace(/"\s+"/g, ""));
}

/**
 * Check DNS MX, SPF, and DMARC records for a domain or email address.
 * Uses Node dns/promises with automatic DNS-over-HTTPS fallback (zero dependencies).
 */
export async function checkDomain(input) {
  const domain = normalizeDomain(input);
  if (!domain) {
    return {
      input: String(input || ""),
      domain: "",
      valid_domain: false,
      mx_valid: false,
      mx_records: [],
      has_spf: false,
      spf_record: "",
      has_dmarc: false,
      dmarc_record: "",
      deliverability_hint: "invalid_domain",
      web_checker: "https://easyleadcloud.com/tools/mx-email-checker",
    };
  }

  let mxRecords = [];
  let mxError = "";
  let usedDoh = false;

  try {
    const mx = await dns.resolveMx(domain);
    mxRecords = mx
      .sort((a, b) => a.priority - b.priority)
      .map((r) => ({ priority: r.priority, exchange: r.exchange.replace(/\.$/, "") }));
  } catch (err) {
    mxError = err?.code || "MX_LOOKUP_FAILED";
    if (["ECONNREFUSED", "ETIMEOUT", "ESERVFAIL", "EAI_AGAIN"].includes(mxError)) {
      const dohMx = await dohQuery(domain, "MX");
      if (dohMx !== null) {
        usedDoh = true;
        mxError = "";
        mxRecords = dohMx
          .map((entry) => {
            const parts = entry.split(/\s+/);
            if (parts.length >= 2 && /^\d+$/.test(parts[0])) {
              return { priority: Number(parts[0]), exchange: parts[1].replace(/\.$/, "") };
            }
            return { priority: 0, exchange: entry.replace(/\.$/, "") };
          })
          .sort((a, b) => a.priority - b.priority);
      }
    }
  }

  let spfRecord = "";
  try {
    if (usedDoh) {
      const flat = parseDohTxt(await dohQuery(domain, "TXT"));
      spfRecord = flat.find((t) => t.toLowerCase().startsWith("v=spf1")) || "";
    } else {
      const txt = await dns.resolveTxt(domain);
      const flat = txt.map((chunks) => chunks.join(""));
      spfRecord = flat.find((t) => t.toLowerCase().startsWith("v=spf1")) || "";
    }
  } catch {
    const flat = parseDohTxt(await dohQuery(domain, "TXT"));
    spfRecord = flat.find((t) => t.toLowerCase().startsWith("v=spf1")) || "";
  }

  let dmarcRecord = "";
  try {
    if (usedDoh) {
      const flat = parseDohTxt(await dohQuery(`_dmarc.${domain}`, "TXT"));
      dmarcRecord = flat.find((t) => t.toLowerCase().startsWith("v=dmarc1")) || "";
    } else {
      const dtxt = await dns.resolveTxt(`_dmarc.${domain}`);
      const flat = dtxt.map((chunks) => chunks.join(""));
      dmarcRecord = flat.find((t) => t.toLowerCase().startsWith("v=dmarc1")) || "";
    }
  } catch {
    const flat = parseDohTxt(await dohQuery(`_dmarc.${domain}`, "TXT"));
    dmarcRecord = flat.find((t) => t.toLowerCase().startsWith("v=dmarc1")) || "";
  }

  const mxValid = mxRecords.length > 0 && !mxRecords.every((r) => !r.exchange || r.exchange === ".");
  let hint = "no_mx";
  if (mxValid && spfRecord && dmarcRecord) {
    hint = "ready_mx_spf_dmarc";
  } else if (mxValid && (spfRecord || dmarcRecord)) {
    hint = "mx_ok_partial_auth";
  } else if (mxValid) {
    hint = "mx_ok_missing_spf_dmarc";
  } else if (mxError) {
    hint = `no_mx (${mxError})`;
  }

  return {
    input: String(input),
    domain,
    valid_domain: true,
    mx_valid: mxValid,
    mx_records: mxRecords,
    has_spf: Boolean(spfRecord),
    spf_record: spfRecord,
    has_dmarc: Boolean(dmarcRecord),
    dmarc_record: dmarcRecord,
    deliverability_hint: hint,
    web_checker: "https://easyleadcloud.com/tools/mx-email-checker",
  };
}
