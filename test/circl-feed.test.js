import test from "node:test";
import assert from "node:assert/strict";
import { normalizeCirclEvent, selectRecentCirclEvents } from "../lib/circl-feed.js";

const uuid = "661d5363-22b0-43df-82f1-bcc20abe1822";

test("CIRCL manifest selects recent UUID events and applies a bounded limit", () => {
  const now = 1_800_000_000_000;
  const manifest = {
    [uuid]: { timestamp: String(Math.floor(now / 1000) - 3600) },
    "not-a-uuid": { timestamp: String(Math.floor(now / 1000)) },
    "761d5363-22b0-43df-82f1-bcc20abe1822": { timestamp: String(Math.floor(now / 1000) - 200000) },
  };
  const selected = selectRecentCirclEvents(manifest, now, 72, 1);
  assert.equal(selected.length, 1);
  assert.equal(selected[0].uuid, uuid);
});

test("CIRCL event parser keeps valid to_ids hashes and network indicators", () => {
  const result = normalizeCirclEvent({
    Event: {
      info: "Test threat event",
      Tag: [{ name: "tlp:clear" }],
      Attribute: [
        { type: "sha256", value: "a".repeat(64), to_ids: true },
        { type: "sha1", value: "b".repeat(40), to_ids: "1" },
        { type: "ip-src", value: "192.0.2.8", to_ids: true },
        { type: "domain", value: "evil.example", to_ids: true },
        { type: "url", value: "https://evil.example/payload", to_ids: true },
        { type: "sha256", value: "bad-hash", to_ids: true },
        { type: "domain", value: "good.example", to_ids: false },
        { type: "ip-dst", value: "not-an-ip", to_ids: true },
      ],
    },
  }, uuid);
  assert.equal(result.length, 5);
  assert.equal(result[0].indicator_type, "hash");
  assert.equal(result[1].value, "b".repeat(40));
  assert.equal(result[2].indicator_type, "ip");
  assert.equal(result[3].indicator_type, "domain");
  assert.equal(result[4].indicator_type, "url");
  assert.match(result[0].source_reference, new RegExp(uuid));
});

test("CIRCL event parser rejects malformed envelopes and event identifiers", () => {
  assert.throws(() => normalizeCirclEvent({}, uuid), /circl_invalid_event/);
  assert.throws(() => normalizeCirclEvent({ Event: {} }, "bad"), /circl_invalid_event_id/);
  assert.throws(() => selectRecentCirclEvents([], Date.now()), /circl_invalid_manifest/);
});
