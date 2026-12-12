import test from "node:test";
import assert from "node:assert/strict";
import { normalizeAprensecHashes } from "../lib/aprensec-feed.js";

const SHA256 = "a".repeat(64);
const SHA1 = "b".repeat(40);
const MD5 = "c".repeat(32);

test("Aprensec imports the three hash algorithms independently with evidence", () => {
  const csv = [
    "sha256,sha1,md5,family,file_type,research,clamav,yara,first_seen,listed",
    [SHA256, SHA1, MD5, "TestRAT", "Windows program", "Research Lab", "Win.Test", "Test_Rule", "2026-01-02", "2026-12-12"].join(","),
  ].join("\n");
  const result = normalizeAprensecHashes(csv);
  assert.equal(result.rows_accepted, 1);
  assert.equal(result.indicators.length, 3);
  assert.deepEqual(result.counts, { sha256: 1, sha1: 1, md5: 1 });
  assert.equal(result.indicators.find((item) => item.tags.includes("sha256")).value, SHA256);
  assert.equal(result.indicators.find((item) => item.tags.includes("sha1")).value, SHA1);
  assert.equal(result.indicators.find((item) => item.tags.includes("md5")).value, MD5);
  assert.equal(result.indicators[0].distributable, true);
  assert.equal(result.indicators[0].validation_status, "source_corroborated");
});

test("Aprensec parser ignores malformed hashes and deduplicates per algorithm", () => {
  const csv = [
    "sha256,sha1,md5,family,file_type,research,clamav,yara,first_seen,listed",
    [SHA256, "invalid", "", "Family", "Windows", "", "", "", "", "2026-12-12"].join(","),
    [SHA256, "", MD5, "Family", "Windows", "", "", "", "", "2026-12-12"].join(","),
  ].join("\n");
  const result = normalizeAprensecHashes(csv);
  assert.equal(result.indicators.length, 2);
  assert.deepEqual(result.counts, { sha256: 1, sha1: 0, md5: 1 });
});

test("Aprensec parser handles quoted CSV metadata and rejects unusable feeds", () => {
  const csv = [
    "sha256,sha1,md5,family,file_type,research,clamav,yara,first_seen,listed",
    [SHA256, "", "", '"Family, Variant"', "Windows program", '"Research, Lab"', "", "", "2026-01-02", "2026-12-12"].join(","),
  ].join("\n");
  const result = normalizeAprensecHashes(csv);
  assert.match(result.indicators[0].description, /Family, Variant/);
  assert.throws(() => normalizeAprensecHashes(""), /aprensec_empty_feed/);
  assert.throws(() => normalizeAprensecHashes("sha256,sha1,md5\ninvalid,invalid,invalid"), /aprensec_no_valid_hashes/);
});
