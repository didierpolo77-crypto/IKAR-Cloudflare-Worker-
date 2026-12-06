import { cert, getApps, initializeApp } from "firebase-admin/app";
import { getAuth } from "firebase-admin/auth";

let authPromise;
const buckets = new Map();

function firebaseAuth() {
  if (!authPromise) {
    authPromise = (async () => {
      const raw = (process.env.FIREBASE_SERVICE_ACCOUNT_JSON || "").trim();
      if (!raw) throw new Error("FIREBASE_SERVICE_ACCOUNT_JSON is not configured");
      let serviceAccount;
      try { serviceAccount = JSON.parse(raw); }
      catch { throw new Error("FIREBASE_SERVICE_ACCOUNT_JSON is invalid JSON"); }
      const projectId = (process.env.FIREBASE_PROJECT_ID || serviceAccount.project_id || "").trim();
      if (!projectId) throw new Error("Firebase project ID is missing");
      const app = getApps().find((item) => item.name === "ikar-firebase-auth") ||
        initializeApp({ credential: cert({ ...serviceAccount, projectId }), projectId }, "ikar-firebase-auth");
      return getAuth(app);
    })();
  }
  return authPromise;
}

export async function verifyFirebaseBearer(header) {
  if (typeof header !== "string" || !header.startsWith("Bearer ")) return null;
  const token = header.slice(7).trim();
  if (!token || token.length > 8192) return null;
  try {
    const decoded = await (await firebaseAuth()).verifyIdToken(token, true);
    if (decoded.firebase?.sign_in_provider !== "anonymous") return null;
    return { uid: decoded.uid, projectId: decoded.aud };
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
