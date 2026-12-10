import test from "node:test";
import assert from "node:assert/strict";
import { normalizeYaraifyLookup } from "../api/v1/yaraify.js";

test("normalizes hash lookup and exposes only bounded YARA/ClamAV metadata", () => {
  const result = normalizeYaraifyLookup({
    query_status: "ok",
    data: {
      metadata: { sha256_hash: "a".repeat(64), file_size: "1234", file_type_mime: "application/x-dosexec", sightings: "3" },
      tasks: [{
        static_results: [{ rule_name: "MALW_Test", author: "Researcher", tlp: "WHITE", rule_text: "must not leak" }],
        clamav_results: ["Trojan.Test"],
        unpack_results: [{ unpacked_yara_matches: [{ rule_name: "Unpacked_Test", tlp: "GREEN" }] }],
      }],
    },
  }, "a".repeat(64));
  assert.equal(result.found, true);
  assert.equal(result.file_size, 1234);
  assert.equal(result.yara_matches.length, 2);
  assert.equal(result.clamav_matches[0], "Trojan.Test");
  assert.equal(JSON.stringify(result).includes("must not leak"), false);
});

test("rejects malformed provider payloads", () => {
  assert.equal(normalizeYaraifyLookup({ query_status: "error" }, "a".repeat(64)), null);
  assert.equal(normalizeYaraifyLookup({ query_status: "ok", data: [] }, "a".repeat(64)), null);
});
