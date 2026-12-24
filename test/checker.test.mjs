import assert from "node:assert/strict";
import test from "node:test";
import { checkDomain, normalizeDomain } from "../src/checker.mjs";

test("normalizeDomain cleans emails, URLs, ports, and www", () => {
  assert.equal(normalizeDomain("user@example.com"), "example.com");
  assert.equal(normalizeDomain("https://www.Example.COM:443/pricing"), "example.com");
  assert.equal(normalizeDomain("not a domain"), "");
});

test("checkDomain returns invalid_domain on malformed input", async () => {
  const res = await checkDomain("bad_input");
  assert.equal(res.valid_domain, false);
  assert.equal(res.mx_valid, false);
  assert.equal(res.deliverability_hint, "invalid_domain");
});

test("checkDomain verifies live MX records for gmail.com", async () => {
  const res = await checkDomain("gmail.com");
  assert.equal(res.valid_domain, true);
  assert.equal(res.mx_valid, true);
  assert.ok(res.mx_records.length > 0);
  assert.equal(res.has_spf, true);
  assert.equal(res.has_dmarc, true);
});
