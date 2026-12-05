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
  const model = configuredModel();
  const apiTokenConfigured = Boolean((process.env.IKAR_API_TOKEN || "").trim());
  const providerTokenConfigured = Boolean((process.env.HF_TOKEN || "").trim());
  return send(res, 200, {
    service: "IKAR Assistant API",
    status: "online",
    provider: "Hugging Face Inference Providers",
    authentication_configured: apiTokenConfigured,
    model_configured: Boolean(model),
    provider_token_configured: providerTokenConfigured,
    model
  });
}
