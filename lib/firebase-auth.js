import { createRemoteJWKSet, jwtVerify } from "jose";

const FIREBASE_JWKS = createRemoteJWKSet(
  new URL("https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com")
);
const buckets = new Map();

export async function verifyFirebaseBearer(header) {
  if (typeof header !== "string" || !header.startsWith("Bearer ")) return null;
  const token = header.slice(7).trim();
  const projectId = (process.env.FIREBASE_PROJECT_ID || "").trim();
  if (!token || token.length > 8192 || !projectId) return null;

  try {
    const { payload } = await jwtVerify(token, FIREBASE_JWKS, {
      issuer: `https://securetoken.google.com/${projectId}`,
      audience: projectId,
      algorithms: ["RS256"],
    });
    if (typeof payload.sub !== "string" || !payload.sub) return null;
    if (payload.firebase?.sign_in_provider !== "anonymous") return null;
    return { uid: payload.sub, projectId };
  } catch {
    return null;
  }
}

// Best-effort per-instance limit. Configure a shared store before relying on this
// across multiple Vercel instances.
export function allowChatRequest(uid, now = Date.now()) {
  const key = String(uid || "");
  if (!key) return false;
  const current = buckets.get(key);
  if (!current || now - current.startedAt >= 60_000) {
    buckets.set(key, { startedAt: now, count: 1 });
    if (buckets.size > 5000) {
      for (const [id, value] of buckets) if (now - value.startedAt >= 60_000) buckets.delete(id);
    }
    return true;
  }
  if (current.count >= 20) return false;
  current.count += 1;
  return true;
}
