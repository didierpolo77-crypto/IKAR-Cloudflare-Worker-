import test from "node:test";
import assert from "node:assert/strict";
import { normalizeDeviceTelemetry } from "../lib/device-telemetry.js";

test("normalizes device status and hashes the Firebase identity", () => {
  const payload = normalizeDeviceTelemetry({
    device: {
      device_name: "Infinix",
      manufacturer: "Infinix",
      model: "X6532C",
      android_version: "14",
      android_sdk: 34,
      protection_states: { antivirus: true, yara: false, unexpected: true },
      yara_signature_count: 1234,
    },
    events: [],
  }, "firebase-user-1", "2026-12-08T00:00:00.000Z");

  assert.ok(payload);
  assert.match(payload.device.device_id, /^[a-f0-9]{64}$/);
  assert.equal(payload.device.device_name, "Infinix");
  assert.equal(payload.device.protection_states.antivirus, true);
  assert.equal(payload.device.protection_states.yara, false);
  assert.equal("unexpected" in payload.device.protection_states, false);
  assert.equal(payload.device.yara_signature_count, 1234);
});

test("limits and filters events and bounds user-controlled strings", () => {
  const events = Array.from({ length: 55 }, (_, index) => ({
    event_id: `evt-${index}`,
    event_type: "scan",
    severity: "critical",
    title: "X".repeat(300),
    details: "D".repeat(3000),
  }));
  events.push({ event_id: "", event_type: "scan", title: "invalid" });

  const payload = normalizeDeviceTelemetry({ device: {}, events }, "firebase-user-2");
  assert.equal(payload.events.length, 50);
  assert.equal(payload.events[0].title.length, 160);
  assert.equal(payload.events[0].details.length, 2000);
});

test("rejects missing device data and invalid identity", () => {
  assert.equal(normalizeDeviceTelemetry({}, "uid"), null);
  assert.equal(normalizeDeviceTelemetry({ device: {} }, ""), null);
});
