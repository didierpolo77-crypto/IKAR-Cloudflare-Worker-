import { configuredModel } from "../lib/ai.js";

function send(res, status, data) {
  res.statusCode = status;
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.setHeader("Cache-Control", "no-store, max-age=0");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.end(JSON.stringify(data));
}

export default function handler(req, res) {
  if (req.method !== "GET") {
    res.setHeader("Allow", "GET");
    return send(res, 405, { status: "method_not_allowed" });
  }
  const geminiConfigured = Boolean((process.env.GEMINI_API_KEY || "").trim());
  const huggingFaceConfigured = Boolean((process.env.HF_TOKEN || "").trim());
  const firebaseConfigured = Boolean((process.env.FIREBASE_SERVICE_ACCOUNT_JSON || "").trim());
  const apiTokenConfigured = Boolean((process.env.IKAR_API_TOKEN || "").trim());
  return send(res, 200, {
    service: "IKAR Assistant API",
    status: "online",
    authentication_configured: firebaseConfigured || apiTokenConfigured,
    authentication: firebaseConfigured ? "firebase-anonymous" : (apiTokenConfigured ? "legacy-token" : "not-configured"),
    providers: {
      gemini: { configured: geminiConfigured, model: configuredModel("gemini") },
      huggingface: { configured: huggingFaceConfigured, model: configuredModel("huggingface") }
    }
  });
}
