const API_BASE = "https://api.tweetfeed.live/v1/week";
const HASH_PATTERNS = {
  md5: /^[a-f0-9]{32}$/i,
  sha256: /^[a-f0-9]{64}$/i,
};

function clean(value, max = 500) {
  return typeof value === "string" ? value.trim().slice(0, max) : "";
}

function safeDate(value) {
  const raw = clean(value, 40);
  if (!/^\\d{4}-\\d{2}-\\d{2} \\d{2}:\\d{2}:\\d{2}$/.test(raw)) return undefined;
  const date = new Date(raw.replace(" ", "T") + "Z");
  return Number.isNaN(date.getTime()) ? undefined : date.toISOString();
}

function safeTags(value) {
  return Array.isArray(value)
    ? [...new Set(value.map((tag) => clean(tag, 60).replace(/^#/, "").toLowerCase()).filter((tag) => /^[a-z0-9_-]{1,60}$/.test(tag)))]
        .slice(0, 20)
    : [];
}

export function normalizeTweetFeedHashes({ md5 = [], sha256 = [] } = {}) {
  if (!Array.isArray(md5) || !Array.isArray(sha256)) {
    throw new Error("tweetfeed_invalid_response");
  }
  const indicators = [];
  for (const [algorithm, rows] of [["md5", md5], ["sha256", sha256]]) {
    for (const row of rows) {
      const value = clean(row?.value, 128).toLowerCase();
      if (clean(row?.type, 20).toLowerCase() !== algorithm || !HASH_PATTERNS[algorithm].test(value)) continue;
      const author = clean(row?.user, 80);
      const tags = safeTags(row?.tags);
      const tweet = clean(row?.tweet, 500);
      const firstSeen = safeDate(row?.date);
      indicators.push({
        value,
        indicator_type: "hash",
        severity: "medium",
        status: "monitoring",
        description: `Community-reported ${algorithm.toUpperCase()} file hash${author ? " by @" + author : ""}${tags.length ? "; tags: " + tags.join(", ") : ""}. Independent validation required.`.slice(0, 500),
        tags: ["tweetfeed", "community-reported", "file-hash", algorithm, ...tags],
        source: "TweetFeed",
        source_reference: tweet || "https://tweetfeed.live/",
        ...(firstSeen ? { first_seen: firstSeen } : {}),
        validation_status: "pending",
        validation_notes: "TweetFeed republishes public community reports and does not independently verify IOC maliciousness. Do not block solely on this indicator.",
        distributable: false,
      });
    }
  }
  return [...new Map(indicators.map((item) => [(item.tags.includes("md5") ? "md5:" : "sha256:") + item.value, item])).values()];
}

export const TWEETFEED_HASH_URLS = {
  md5: API_BASE + "/md5",
  sha256: API_BASE + "/sha256",
};
