import { timingSafeEqual } from "node:crypto";

export const DEFAULT_HF_MODEL = "deepseek-ai/DeepSeek-V4.1-Flash:cheapest";
export const DEFAULT_GEMINI_MODEL = "gemini-3.8-flash";
export const HF_CHAT_URL = "https://router.huggingface.co/v1/chat/completions";
export const GEMINI_API_BASE = "https://generativelanguage.googleapis.com/v1beta/models/";
export const SYSTEM_PROMPT = `Tu es IKAR, un assistant numérique francophone, utile, calme et honnête.
Réponds en français sauf demande contraire. Sois clair, pratique et concis.
N'affirme jamais avoir effectué une action sur le téléphone si elle n'a pas réellement été exécutée.
Explique les limites d'Android et demande une confirmation avant toute action sensible.
Pour les questions de sécurité, distingue les indices d'une preuve et recommande des étapes prudentes.`;

export function bearerAuthorized(header, expectedToken) {
  if (typeof expectedToken !== "string" || !expectedToken.trim()) return false;
  if (typeof header !== "string" || !header.startsWith("Bearer ")) return false;
  const supplied = Buffer.from(header.slice(7).trim());
  const expected = Buffer.from(expectedToken.trim());
  return supplied.length === expected.length && timingSafeEqual(supplied, expected);
}

export function normalizeProvider(value) {
  const provider = typeof value === "string" ? value.trim().toLowerCase() : "huggingface";
  return ["gemini", "huggingface"].includes(provider) ? provider : null;
}

export function normalizeChatPayload(body) {
  if (!body || typeof body !== "object" || Array.isArray(body)) return { ok: false, error: "invalid_json" };
  if (typeof body.message !== "string" || !body.message.trim() || body.message.length > 4000) {
    return { ok: false, error: "invalid_message" };
  }
  const provider = normalizeProvider(body.provider);
  if (!provider) return { ok: false, error: "invalid_provider" };
  const history = Array.isArray(body.history) ? body.history.slice(-10) : [];
  const normalized = [];
  for (const item of history) {
    if (!item || !["user", "assistant"].includes(item.role) ||
        typeof item.content !== "string" || !item.content.trim() || item.content.length > 2000) {
      return { ok: false, error: "invalid_history" };
    }
    normalized.push({ role: item.role, content: item.content.trim() });
  }
  return { ok: true, message: body.message.trim(), history: normalized, provider };
}

export function configuredModel(provider = "huggingface", env = process.env) {
  return provider === "gemini"
    ? (env.GEMINI_MODEL || DEFAULT_GEMINI_MODEL).trim()
    : (env.HF_MODEL || DEFAULT_HF_MODEL).trim();
}

export function buildGeminiPayload(message, history = []) {
  return {
    systemInstruction: { parts: [{ text: SYSTEM_PROMPT }] },
    contents: [
      ...history.map((turn) => ({
        role: turn.role === "assistant" ? "model" : "user",
        parts: [{ text: turn.content }]
      })),
      { role: "user", parts: [{ text: message }] }
    ],
    generationConfig: { temperature: 0.6, maxOutputTokens: 768 }
  };
}

export function extractGeminiReply(result) {
  const parts = result?.candidates?.[0]?.content?.parts;
  if (!Array.isArray(parts)) return "";
  return parts.map((part) => typeof part?.text === "string" ? part.text : "").join("").trim();
}

export function providerFailure(status, provider = "huggingface") {
  const name = provider === "gemini" ? "Gemini" : "Hugging Face";
  if (status === 429) return { status: 503, error: "ai_rate_limited", message: `${name} limite temporairement les demandes. Réessaie dans un instant.` };
  if (status === 401 || status === 403) return { status: 502, error: "ai_provider_auth_failed", message: `Vercel a joint ${name}, mais le fournisseur a refusé l'accès. Vérifie la clé secrète et le modèle dans Vercel.` };
  if (status === 408 || status === 504) return { status: 504, error: "ai_provider_timeout", message: `${name} met trop de temps à répondre. Réessaie avec un message plus court.` };
  return { status: 502, error: "ai_provider_error", message: `${name} n'a pas pu traiter la demande.` };
}
