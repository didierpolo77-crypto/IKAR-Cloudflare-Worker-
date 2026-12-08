import { createHash } from "node:crypto";

const MAX_EVENTS = 50;
const PROTECTION_KEYS = [
  "antivirus", "yara", "firewall", "web_shield",
  "download_monitoring", "notification_monitoring", "background_monitoring",
];
const SEVERITIES = new Set(["critical", "high", "medium", "low", "info"]);

function text(value, maxLength) {
  return typeof value === "string" ? value.trim().slice(0, maxLength) : "";
}

function count(value) {
  return Number.isSafeInteger(value) && value >= 0 && value <= 100_000_000 ? value : undefined;
}

function timestamp(value, now) {
  if (typeof value !== "string" || value.length > 40) return now;
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime()) ? now : parsed.toISOString();
}

export function normalizeDeviceTelemetry(input, firebaseUid, now = new Date().toISOString()) {
  if (!firebaseUid || typeof firebaseUid !== "string") return null;
  if (!input || typeof input !== "object" || Array.isArray(input)) return null;
  const rawDevice = input.device;
  if (!rawDevice || typeof rawDevice !== "object" || Array.isArray(rawDevice)) return null;

  const deviceId = createHash("sha256").update(firebaseUid).digest("hex");
  const protectionStates = {};
  if (rawDevice.protection_states && typeof rawDevice.protection_states === "object") {
    for (const key of PROTECTION_KEYS) {
      if (typeof rawDevice.protection_states[key] === "boolean") {
        protectionStates[key] = rawDevice.protection_states[key];
      }
    }
  }

  const device = {
    device_id: deviceId,
    device_name: text(rawDevice.device_name, 100),
    manufacturer: text(rawDevice.manufacturer, 80),
    model: text(rawDevice.model, 100),
    android_version: text(rawDevice.android_version, 32),
    android_sdk: count(rawDevice.android_sdk),
    app_version: text(rawDevice.app_version, 40),
    abi: text(rawDevice.abi, 80),
    protection_states: protectionStates,
    yara_database_version: text(rawDevice.yara_database_version, 80),
    yara_signature_count: count(rawDevice.yara_signature_count),
    yara_last_sync_at: rawDevice.yara_last_sync_at ? timestamp(rawDevice.yara_last_sync_at, now) : undefined,
    urlhaus_count: count(rawDevice.urlhaus_count),
    urlhaus_last_sync_at: rawDevice.urlhaus_last_sync_at ? timestamp(rawDevice.urlhaus_last_sync_at, now) : undefined,
    threatfox_count: count(rawDevice.threatfox_count),
    threatfox_last_sync_at: rawDevice.threatfox_last_sync_at ? timestamp(rawDevice.threatfox_last_sync_at, now) : undefined,
    malwarebazaar_count: count(rawDevice.malwarebazaar_count),
    malwarebazaar_last_sync_at: rawDevice.malwarebazaar_last_sync_at ? timestamp(rawDevice.malwarebazaar_last_sync_at, now) : undefined,
    last_error: text(rawDevice.last_error, 500),
    reported_at: timestamp(rawDevice.reported_at, now),
  };

  const events = (Array.isArray(input.events) ? input.events.slice(0, MAX_EVENTS) : [])
    .filter((event) => event && typeof event === "object" && !Array.isArray(event))
    .map((event) => ({
      device_id: deviceId,
      event_id: text(event.event_id, 100),
      module: text(event.module, 64),
      event_type: text(event.event_type, 64),
      severity: SEVERITIES.has(event.severity) ? event.severity : "info",
      title: text(event.title, 160),
      details: text(event.details, 2000),
      occurred_at: timestamp(event.occurred_at, now),
      fingerprint: text(event.fingerprint, 128),
    }))
    .filter((event) => event.event_id && event.event_type && event.title);

  return { device, events };
}
