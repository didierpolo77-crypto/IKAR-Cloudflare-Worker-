import test from "node:test";
import assert from "node:assert/strict";
import { normalizeOffseqFeed, OFFSEQ_FEED_URLS } from "../lib/offseq-feed.js";

test("OffSeq parser validates IPs, URLs, SHA-256 and CVEs", () => {
  const result = normalizeOffseqFeed({
    ipv4: "192.0.2.10\nnot-an-ip\n2001:db8::1",
    urls: "https://example.invalid/payload\nftp://example.invalid/a\nnot-a-url",
    hashes: "a".repeat(64) + "\nnot-a-hash",
    cves: "cve,status,honeypot_attacks,cvss\nCVE-2026-12345,exploited,42,9.8\nCVE-2026-7,exposed,1,3.1\nnot-a-cve,unknown,0,0",
  });
  assert.equal(result.length, 4);
  assert.deepEqual(result.map((item) => item.indicator_type), ["ip", "url", "hash", "cve"]);
  assert.equal(result[0].status, "monitoring");
  assert.equal(result[0].validation_status, "pending");
  assert.equal(result[0].distributable, false);
  assert.equal(result[2].value, "a".repeat(64));
  assert.equal(result[3].severity, "critical");
});

test("OffSeq parser deduplicates indicators and accepts empty current hash feed", () => {
  const result = normalizeOffseqFeed({
    ipv4: "192.0.2.10\n192.0.2.10",
    urls: "",
    hashes: "",
    cves: "cve,status\n",
  });
  assert.equal(result.length, 1);
  assert.equal(result[0].indicator_type, "ip");
});

test("OffSeq feed endpoints are stable HTTPS URLs", () => {
  for (const value of Object.values(OFFSEQ_FEED_URLS)) {
    assert.equal(new URL(value).protocol, "https:");
  }
});
