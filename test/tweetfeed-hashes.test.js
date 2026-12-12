import test from "node:test";
import assert from "node:assert/strict";
import { normalizeTweetFeedHashes, TWEETFEED_HASH_URLS } from "../lib/tweetfeed-hashes.js";

test("TweetFeed parser accepts MD5 and SHA-256 separately", () => {
  const md5 = "a".repeat(32);
  const sha256 = "b".repeat(64);
  const result = normalizeTweetFeedHashes({
    md5: [{ type: "md5", value: md5, user: "researcher", tags: ["#malware"], date: "2026-12-12 01:00:00", tweet: "https://x.com/a/status/1" }],
    sha256: [{ type: "sha256", value: sha256, user: "analyst", tags: ["#ransomware"], date: "2026-12-12 02:00:00", tweet: "https://x.com/b/status/2" }],
  });
  assert.equal(result.length, 2);
  assert.equal(result[0].value, md5);
  assert.ok(result[0].tags.includes("md5"));
  assert.equal(result[1].value, sha256);
  assert.ok(result[1].tags.includes("sha256"));
  assert.equal(result[0].status, "monitoring");
  assert.equal(result[0].validation_status, "pending");
  assert.equal(result[0].distributable, false);
  assert.equal(result[0].source_reference, "https://x.com/a/status/1");
});

test("TweetFeed parser rejects wrong lengths, mismatched types and malformed records", () => {
  const result = normalizeTweetFeedHashes({
    md5: [
      { type: "md5", value: "c".repeat(40) },
      { type: "sha256", value: "d".repeat(64) },
      { type: "md5", value: "not-a-hash" },
    ],
    sha256: [{ type: "sha256", value: "e".repeat(64) }],
  });
  assert.equal(result.length, 1);
  assert.equal(result[0].value, "e".repeat(64));
});

test("TweetFeed parser deduplicates each algorithm and keeps algorithm identity", () => {
  const hash = "f".repeat(32);
  const result = normalizeTweetFeedHashes({
    md5: [{ type: "md5", value: hash }, { type: "md5", value: hash }],
    sha256: [],
  });
  assert.equal(result.length, 1);
  assert.ok(result[0].tags.includes("md5"));
});

test("TweetFeed accepts a genuinely empty hash window but rejects invalid response shapes", () => {
  assert.deepEqual(normalizeTweetFeedHashes({ md5: [], sha256: [] }), []);
  assert.throws(() => normalizeTweetFeedHashes({ md5: {}, sha256: [] }), /tweetfeed_invalid_response/);
});

test("TweetFeed API endpoints use the official unauthenticated HTTPS API", () => {
  for (const url of Object.values(TWEETFEED_HASH_URLS)) {
    assert.equal(new URL(url).origin, "https://api.tweetfeed.live");
  }
});
