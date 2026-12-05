import {
  bearerAuthorized,
  configuredModel,
  HF_CHAT_URL,
  normalizeChatPayload,
  providerFailure,
  SYSTEM_PROMPT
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

  const apiToken = (process.env.IKAR_API_TOKEN || "").trim();
  if (!apiToken) {
    return send(res, 503, { error: "api_token_not_configured", message: "Le jeton d'accès IKAR n'est pas configuré sur Vercel." });
  }
  if (!bearerAuthorized(req.headers.authorization, apiToken)) {
    return send(res, 401, { error: "invalid_api_token", message: "Jeton d'accès IKAR refusé." });
  }
  if (!(process.env.HF_TOKEN || "").trim()) {
    return send(res, 503, { error: "ai_not_configured", message: "Le jeton du fournisseur IA n'est pas configuré sur Vercel." });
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
      invalid_history: "L'historique contient un rôle ou un message invalide."
    };
    return send(res, 400, { error: normalized.error, message: messages[normalized.error] });
  }

  const model = configuredModel();
  const messages = [
    { role: "system", content: SYSTEM_PROMPT },
    ...normalized.history,
    { role: "user", content: normalized.message }
  ];

  let upstream;
  try {
    upstream = await fetch(HF_CHAT_URL, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${process.env.HF_TOKEN.trim()}`,
        "Content-Type": "application/json",
        Accept: "application/json"
      },
      body: JSON.stringify({ model, messages, max_tokens: 512, temperature: 0.6 }),
      signal: AbortSignal.timeout(50_000)
    });
  } catch (error) {
    const timedOut = error?.name === "TimeoutError" || error?.name === "AbortError";
    return send(res, timedOut ? 504 : 502, {
      error: timedOut ? "ai_provider_timeout" : "ai_connection_failed",
      message: timedOut
        ? "Le fournisseur IA n'a pas répondu dans le délai autorisé."
        : "Vercel n'a pas réussi à joindre le fournisseur IA. Vérifie la connexion et réessaie."
    });
  }

  if (!upstream.ok) {
    const failure = providerFailure(upstream.status);
    return send(res, failure.status, {
      error: failure.error,
      message: failure.message,
      provider_status: upstream.status
    });
  }

  let result;
  try { result = await upstream.json(); }
  catch {
    return send(res, 502, { error: "invalid_ai_response", message: "Le fournisseur IA a renvoyé une réponse illisible." });
  }

  const reply = result?.choices?.[0]?.message?.content;
  if (typeof reply !== "string" || !reply.trim()) {
    return send(res, 502, { error: "empty_ai_response", message: "Le modèle IA a renvoyé une réponse vide." });
  }

  return send(res, 200, {
    service: "IKAR Assistant API",
    status: "ok",
    provider: "Hugging Face Inference Providers",
    model,
    reply: reply.trim()
  });
}
