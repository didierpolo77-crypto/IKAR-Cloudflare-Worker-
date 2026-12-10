import test from "node:test";
import assert from "node:assert/strict";
import {
  normalizeMalwareBazaar,
  normalizeThreatFox,
  normalizeUrlhaus,
} from "../lib/threat-intel-feeds.js";

test("MalwareBazaar normalizer keeps hash metadata and never imports samples", () => {
  const sha256 = "a".repeat(64);
  const [record] = normalizeMalwareBazaar({
    query_status: "ok",
    data: [{
      sha256_hash: sha256,
      sha1_hash: "b".repeat(40),
      md5_hash: "c".repeat(32),
      signature: "TestFamily",
      file_name: "sample.bin",
      file_type: "exe",
      file_size: "1234",
      first_seen: "2026-12-10 01:02:03",
      tags: ["trojan", "test"],
    }],
  });
  assert.equal(record.sha256, sha256);
  assert.equal(record.malware_family, "TestFamily");
  assert.equal(record.file_size, 1234);
  assert.equal(record.tags.length, 2);
  assert.equal("sample" in record, false);
  assert.equal(JSON.stringify(record).includes("infected"), false);
});

test("MalwareBazaar rejects malformed hashes and accepts empty recent feed", () => {
  assert.deepEqual(normalizeMalwareBazaar({ query_status: "ok", data: [{ sha256_hash: "bad" }, { sha256_hash: "a".repeat(65) }] }), []);
  assert.deepEqual(normalizeMalwareBazaar({ query_status: "no_results" }), []);
  assert.throws(() => normalizeMalwareBazaar({ query_status: "unknown" }), /invalid_response/);
});

test("URLhaus preserves online/offline status and does not turn IPs into domains", () => {
  const records = normalizeUrlhaus({
    query_status: "ok",
    urls: [
      { id: "1", url: "https://bad.example/payload", host: "bad.example", url_status: "online", date_added: "2026-12-10 00:00:00 UTC", tags: ["exe"] },
      { id: "2", url: "http://192.0.2.4/a", host: "192.0.2.4", url_status: "offline" },
      { id: "3", url: "https://uncertain.example/file", host: "uncertain.example", url_status: "unknown" },
    ],
  });
  assert.equal(records.length, 5);
  assert.equal(records[0].status, "active");
  assert.equal(records[1].indicator_type, "domain");
  assert.equal(records[2].status, "monitoring");
  assert.equal(records[3].status, "monitoring");
  assert.equal(records[4].status, "monitoring");
  assert.equal(records.some((record) => record.value === "192.0.2.4" && record.indicator_type === "domain"), false);
  assert.equal(records[2].last_seen, undefined);
  assert.deepEqual(normalizeUrlhaus({ query_status: "no_results" }), []);
});

test("ThreatFox maps real hash IOC type names and keeps only provider confidence", () => {
  const [hash, low] = normalizeThreatFox({
    query_status: "ok",
    data: [
      { ioc: "d".repeat(64), ioc_type: "sha256_hash", confidence_level: "85", malware_printable: "TestRAT" },
      { ioc: "bad.example", ioc_type: "domain", confidence_level: "unknown" },
      { ioc: "ignored", ioc_type: "unsupported" },
    ],
  });
  assert.equal(hash.indicator_type, "hash");
  assert.equal(hash.confidence, 85);
  assert.equal(hash.severity, "high");
  assert.equal(low.confidence, undefined);
  assert.equal(low.severity, "medium");
  const [blankConfidence] = normalizeThreatFox({
    query_status: "ok",
    data: [{ ioc: "blank.example", ioc_type: "domain", confidence_level: "   " }],
  });
  assert.equal(blankConfidence.confidence, undefined);
  assert.equal(normalizeThreatFox({ query_status: "no_result" }).length, 0);
});

test("ThreatFox rejects invalid response envelopes", () => {
  assert.throws(() => normalizeThreatFox({ query_status: "error" }), /invalid_response/);
});
