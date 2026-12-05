import test from "node:test";
import assert from "node:assert/strict";
import {
  bearerAuthorized, buildGeminiPayload, configuredModel, extractGeminiReply,
  normalizeChatPayload, normalizeProvider, parseAgentPlan, providerFailure
} from "../lib/ai.js";

test("Bearer token comparison accepts only the exact configured token", () => {
  assert.equal(bearerAuthorized("Bearer secret-token-123456", "secret-token-123456"), true);
  assert.equal(bearerAuthorized("Bearer wrong-token", "secret-token-123456"), false);
  assert.equal(bearerAuthorized("secret-token-123456", "secret-token-123456"), false);
  assert.equal(bearerAuthorized("Bearer secret-token-123456", ""), false);
});

test("chat payload defaults to Hugging Face for older clients and accepts explicit providers", () => {
  assert.equal(normalizeChatPayload({ message: "Bonjour" }).provider, "huggingface");
  assert.equal(normalizeChatPayload({ message: "Bonjour", provider: "gemini" }).provider, "gemini");
  assert.equal(normalizeProvider("other"), null);
});

test("chat payload is normalized and history is limited to the latest ten turns", () => {
  const history = Array.from({ length: 12 }, (_, i) => ({ role: i % 2 ? "assistant" : "user", content: ` turn ${i} ` }));
  const result = normalizeChatPayload({ message: "  Bonjour  ", history, provider: "gemini" });
  assert.equal(result.ok, true);
  assert.equal(result.message, "Bonjour");
  assert.equal(result.history.length, 10);
  assert.equal(result.history[0].content, "turn 2");
  assert.equal(result.provider, "gemini");
});

test("chat payload rejects oversized messages, malformed history and invalid providers", () => {
  assert.equal(normalizeChatPayload({ message: "x".repeat(4001) }).error, "invalid_message");
  assert.equal(normalizeChatPayload({ message: "hello", history: [{ role: "system", content: "bad" }] }).error, "invalid_history");
  assert.equal(normalizeChatPayload({ message: "hello", provider: "unknown" }).error, "invalid_provider");
});

test("Gemini payload maps assistant history to model role and extracts text", () => {
  const payload = buildGeminiPayload("Salut", [{ role: "assistant", content: "Bonjour" }, { role: "user", content: "Ça va ?" }]);
  assert.equal(payload.contents[0].role, "model");
  assert.equal(payload.contents[1].role, "user");
  assert.equal(payload.contents[2].parts[0].text, "Salut");
  assert.equal(extractGeminiReply({ candidates: [{ content: { parts: [{ text: "Réponse " }, { text: "Gemini" }] } }] }), "Réponse Gemini");
  assert.equal(extractGeminiReply({}), "");
});

test("provider-specific model defaults and safe error mapping", () => {
  assert.equal(configuredModel("gemini", {}), "gemini-3.8-flash");
  assert.equal(configuredModel("huggingface", {}), "deepseek-ai/DeepSeek-V4.1-Flash:cheapest");
  assert.equal(configuredModel("gemini", { GEMINI_MODEL: "custom-flash" }), "custom-flash");
  assert.equal(providerFailure(429, "gemini").error, "ai_rate_limited");
  assert.equal(providerFailure(401, "gemini").error, "ai_provider_auth_failed");
  assert.equal(providerFailure(504, "gemini").status, 504);
});


test("agent mode is opt-in and accepts only a constrained action catalogue", () => {
  assert.equal(normalizeChatPayload({ message: "Salut" }).agentMode, false);
  assert.equal(normalizeChatPayload({ message: "Ouvre Chrome", provider: "gemini", agentMode: true }).agentMode, true);
  const plan = parseAgentPlan(JSON.stringify({
    message: "Je peux ouvrir Chrome.",
    action: { id: "open_app", parameters: { app_name: "Chrome" }, risk: "low", requires_confirmation: true }
  }));
  assert.equal(plan.action.id, "open_app");
  assert.equal(plan.action.requires_confirmation, true);
  assert.equal(parseAgentPlan(JSON.stringify({
    message: "Supprime les fichiers.",
    action: { id: "delete_file", parameters: {}, risk: "destructive", requires_confirmation: false }
  })), null);
  assert.equal(parseAgentPlan("not json"), null);
});

test("agent Gemini payload uses JSON-only decision instructions", () => {
  const payload = buildGeminiPayload("Ouvre Chrome", [], true);
  assert.match(payload.systemInstruction.parts[0].text, /EXCLUSIVEMENT/);
  assert.equal(payload.generationConfig.responseMimeType, "application/json");
});
