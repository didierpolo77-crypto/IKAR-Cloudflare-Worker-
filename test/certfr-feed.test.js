import test from "node:test";
import assert from "node:assert/strict";
import { normalizeCertFrHashes } from "../lib/certfr-feed.js";

test("CERT-FR parser accepts SHA-1 CSV records and ignores headers and malformed rows", () => {
  const rows = [
    "SHA1,threatid",
    "a".repeat(40) + ",661d5363-22b0-43df-82f1-bcc20abe1822",
    "not-a-hash,invalid",
    "b".repeat(40) + ",",
  ].join("\n");
  const result = normalizeCertFrHashes(rows);
  assert.equal(result.length, 2);
  assert.equal(result[0].value, "a".repeat(40));
  assert.equal(result[0].indicator_type, "hash");
  assert.match(result[0].source_reference, /661d5363-22b0-43df-82f1-bcc20abe1822\.json$/);
  assert.equal(result[1].source_reference, "https://misp.cert.ssi.gouv.fr/feed-misp/hashes.csv");
});

test("CERT-FR parser supports semicolon CSV and deduplicates hashes", () => {
  const hash = "c".repeat(40);
  const result = normalizeCertFrHashes(hash + ";id\n" + hash + ";id");
  assert.equal(result.length, 1);
});

test("CERT-FR parser rejects empty or unusable feeds", () => {
  assert.throws(() => normalizeCertFrHashes(""), /certfr_empty_feed/);
  assert.throws(() => normalizeCertFrHashes("header\ninvalid"), /certfr_no_valid_hashes/);
});
