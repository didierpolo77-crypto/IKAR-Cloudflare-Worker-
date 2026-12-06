import { allowChatRequest, verifyFirebaseBearer } from "../../lib/firebase-auth.js";
import {
  bearerAuthorized,
  buildGeminiPayload,
  configuredModel,
  extractGeminiReply,
  GEMINI_API_BASE,
  HF_CHAT_URL,
  normalizeChatPayload,
  providerFailure,
  parseAgentPlan,
} from "../../lib/ai.js";

export const config = { maxDuration: 60 };

function send(res, status, data) {
  res.statusCode = status;
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.setHeader("Cache-Control", "no-store, max-age=0");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("Vary", "Authorization");
  res.end(JSON.stringify(data));
}

export default async function handler(req, res) {
  if (req.method !== "POST") {
    res.setHeader("Allow", "POST");
    return send(res, 405, { error: "method_not_allowed", message: "Utilise POST pour envoyer un message." });
  }

  let firebaseUser = null;
  if ((process.env.FIREBASE_SERVICE_ACCOUNT_JSON || "").trim()) {
    firebaseUser = await verifyFirebaseBearer(req.headers.authorization);
    if (!firebaseUser) return send(res, 401, { error: "invalid_firebase_token", message: "Session Firebase invalide ou expirée. Relance IKAR pour te reconnecter." });
    if (!allowChatRequest(firebaseUser.uid)) return send(res, 429, { error: "rate_limited", message: "Trop de demandes. Réessaie dans une minute." });
  } else {
    // Transitional compatibility until Firebase Admin credentials are configured on Vercel.
    const apiToken = (process.env.IKAR_API_TOKEN || "").trim();
    if (!apiToken) return send(res, 503, { error: "firebase_not_configured", message: "L'authentification Firebase n'est pas encore configurée sur Vercel." });
    if (!bearerAuthorized(req.headers.authorization, apiToken)) return send(res, 401, { error: "invalid_api_token", message: "Jeton d'accès IKAR refusé." });
  }

  let body = req.body;
  if (typeof body === "string") {
    try { body = JSON.parse(body); }
    catch { return send(res, 400, { error: "invalid_json", message: "Le corps JSON est invalide." }); }
  }
  const normalized = normalizeChatPayload(body);
  if (!normalized.ok) {
    const messages = {
      invalid_json: "Le corps de la requête doit être un objet JSON.",
      invalid_message: "Le message est vide ou dépasse la limite de 4 000 caractères.",
      invalid_history: "L'historique contient un rôle ou un message invalide.",
      invalid_provider: "Choisis Gemini ou Hugging Face dans les paramètres IA."
    };
    return send(res, 400, { error: normalized.error, message: messages[normalized.error] });
  }

  const { provider, message, history, agentMode } = normalized;
  if (agentMode && provider !== "gemini") {
    return send(res, 400, { error: "agent_requires_gemini", message: "Le mode décisionnel IKAR nécessite le fournisseur Gemini." });
  }
  const model = configuredModel(provider);
  let upstream;
  try {
    if (provider === "gemini") {
      const key = (process.env.GEMINI_API_KEY || "").trim();
      if (!key) return send(res, 503, { error: "ai_not_configured", message: "La clé GEMINI_API_KEY n'est pas configurée dans les variables secrètes de Vercel." });
      const url = `${GEMINI_API_BASE}${encodeURIComponent(model)}:generateContent`;
      upstream = await fetch(url, {
        method: "POST",
        headers: { "x-goog-api-key": key, "Content-Type": "application/json", Accept: "application/json" },
        body: JSON.stringify(buildGeminiPayload(message, history, agentMode)),
        signal: AbortSignal.timeout(50_000)
      });
    } else {
      const token = (process.env.HF_TOKEN || "").trim();
      if (!token) return send(res, 503, { error: "ai_not_configured", message: "La clé HF_TOKEN n'est pas configurée dans les variables secrètes de Vercel." });
      upstream = await fetch(HF_CHAT_URL, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json", Accept: "application/json" },
        body: JSON.stringify({
          model,
          messages: [
            { role: "system", content: "Tu es IKAR, un assistant numérique francophone. Réponds clairement et honnêtement. N'affirme jamais avoir exécuté une action Android sans preuve. Demande confirmation avant toute action sensible." },
            ...history,
            { role: "user", content: message }
          ],
          max_tokens: 512,
          temperature: 0.6
        }),
        signal: AbortSignal.timeout(50_000)
      });
    }
  } catch (error) {
    const timedOut = error?.name === "TimeoutError" || error?.name === "AbortError";
    return send(res, timedOut ? 504 : 502, {
      error: timedOut ? "ai_provider_timeout" : "ai_connection_failed",
      message: timedOut ? "Le fournisseur IA n'a pas répondu dans le délai autorisé." : "Vercel n'a pas réussi à joindre le fournisseur IA. Vérifie la connexion et réessaie."
    });
  }

  if (!upstream.ok) {
    const failure = providerFailure(upstream.status, provider);
    return send(res, failure.status, { error: failure.error, message: failure.message, provider_status: upstream.status });
  }

  let result;
  try { result = await upstream.json(); }
  catch { return send(res, 502, { error: "invalid_ai_response", message: "Le fournisseur IA a renvoyé une réponse illisible." }); }

  const reply = provider === "gemini"
    ? extractGeminiReply(result)
    : result?.choices?.[0]?.message?.content?.trim();
  if (typeof reply !== "string" || !reply.trim()) {
    return send(res, 502, { error: "empty_ai_response", message: "Le modèle IA a renvoyé une réponse vide." });
  }

  const agentPlan = agentMode ? parseAgentPlan(reply.trim()) : null;
  if (agentMode && !agentPlan) {
    return send(res, 502, { error: "invalid_agent_plan", message: "Gemini a renvoyé un plan invalide. Aucune action ne sera proposée." });
  }

  return send(res, 200, {
    service: "IKAR Assistant API",
    status: "ok",
    provider,
    model,
    reply: reply.trim(),
    ...(agentMode ? { agentPlan } : {})
  });
}
