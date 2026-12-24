#!/usr/bin/env node
import { readFileSync } from "node:fs";
import { checkDomain } from "../src/checker.mjs";

const args = process.argv.slice(2);
const asJson = args.includes("--json");
const fileIdx = args.indexOf("--file");
const targets = [];

if (fileIdx !== -1 && args[fileIdx + 1]) {
  const lines = readFileSync(args[fileIdx + 1], "utf8")
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith("#"));
  targets.push(...lines);
}

for (let i = 0; i < args.length; i++) {
  if (args[i] === "--json") continue;
  if (args[i] === "--file") {
    i++;
    continue;
  }
  targets.push(args[i]);
}

if (targets.length === 0 || args.includes("-h") || args.includes("--help")) {
  console.log(`easyleadcloud-mx-check — Free DNS MX, SPF & DMARC verifier

Usage:
  elc-mx-check <domain-or-email> [more...] [--json]
  elc-mx-check --file domains.txt [--json]

Web UI: https://easyleadcloud.com/tools/mx-email-checker`);
  process.exit(targets.length === 0 ? 1 : 0);
}

const results = await Promise.all(targets.map((t) => checkDomain(t)));

if (asJson) {
  console.log(JSON.stringify(results.length === 1 ? results[0] : results, null, 2));
} else {
  for (const r of results) {
    const badge = r.mx_valid ? "PASS" : "FAIL";
    const mxHost = r.mx_records[0]?.exchange || "-";
    console.log(
      `[${badge}] ${r.domain || r.input} | MX=${r.mx_records.length} (${mxHost}) | SPF=${r.has_spf ? "yes" : "no"} | DMARC=${r.has_dmarc ? "yes" : "no"} | ${r.deliverability_hint}`
    );
  }
  console.log("\nBrowser checker: https://easyleadcloud.com/tools/mx-email-checker");
}

process.exit(results.some((r) => r.mx_valid) ? 0 : 2);
