// AI Proxy client for security risk explanation
// Extension → Your Server → Gemini

const DEFAULT_AI_PROXY_URL = "http://localhost:3000/scan";
const MAX_PAYLOAD_CHARS = 3500;

/**
 * Only send data to HTTPS, or to plain HTTP on this computer (the local ai-proxy).
 * Prevents visited hostnames being sent unencrypted to a remote server.
 */
export function isSafeProxyUrl(raw) {
  let u;
  try {
    u = new URL(String(raw || ""));
  } catch {
    return false;
  }
  if (u.username || u.password) return false;
  if (u.protocol === "https:") return true;
  if (u.protocol === "http:") {
    return ["localhost", "127.0.0.1", "[::1]"].includes(u.hostname);
  }
  return false;
}

function looksLikeHtml(s) {
  const t = String(s ?? "");
  return /<\s*\/?\s*[a-z][\s\S]*>/i.test(t);
}

function clampInt(n, fallback = 0) {
  const x = Number(n);
  return Number.isFinite(x) ? Math.max(0, Math.floor(x)) : fallback;
}

function safeString(s, maxLen = 200) {
  const t = (s == null) ? "" : String(s);
  const trimmed = t.trim().slice(0, maxLen);
  return looksLikeHtml(trimmed) ? "" : trimmed;
}

function sanitizeSummary(summary) {
  const s = summary || {};
  const out = {
    page: {
      hostname: safeString(s?.page?.hostname, 200),
      protocol: safeString(s?.page?.protocol, 10)
    },
    fields: {
      passwordInputs: clampInt(s?.fields?.passwordInputs),
      emailInputs: clampInt(s?.fields?.emailInputs),
      creditCardLikeInputs: clampInt(s?.fields?.creditCardLikeInputs)
    },
    keywords: {
      totalKeywordHits: clampInt(s?.keywords?.totalKeywordHits),
      uniqueKeywordsHit: clampInt(s?.keywords?.uniqueKeywordsHit)
    },
    assessment: {
      level: safeString(s?.assessment?.level, 12) || "unknown",
      score: Number.isFinite(Number(s?.assessment?.score))
        ? Number(s.assessment.score)
        : undefined,
      reasons: Array.isArray(s?.assessment?.reasons)
        ? s.assessment.reasons
            .map(r => safeString(r, 160))
            .filter(Boolean)
            .slice(0, 6)
        : []
    }
  };

  let json = JSON.stringify(out);

  if (json.length > MAX_PAYLOAD_CHARS) {
    out.assessment.reasons = out.assessment.reasons.slice(0, 3);
    json = JSON.stringify(out);
  }

  if (looksLikeHtml(json)) return null;

  return out;
}

/**
 * CALL YOUR BACKEND (NOT GEMINI)
 */
export async function getSecurityRiskExplanation(summary, signal) {

  // Back-compat overload:
  // - old: (summary, signal)
  // - new: (summary, { signal, proxyUrl, extensionToken })
  let proxyUrl = DEFAULT_AI_PROXY_URL;
  let extensionToken = "";
  let abortSignal = signal;

  if (signal && typeof signal === "object" && ("proxyUrl" in signal || "extensionToken" in signal || "signal" in signal)) {
    proxyUrl = signal.proxyUrl || DEFAULT_AI_PROXY_URL;
    extensionToken = signal.extensionToken || "";
    abortSignal = signal.signal;
  }

  if (!isSafeProxyUrl(proxyUrl)) {
    throw new Error("proxy_url_not_allowed: use https:// or http://localhost");
  }
  if (!extensionToken) {
    throw new Error("missing_token: paste PROXY_TOKEN from ai-proxy/.env into AI Settings");
  }

  const sanitized = sanitizeSummary(summary);
  if (!sanitized) return null;

  let res;

  try {
    res = await fetch(proxyUrl, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",

        // 🔥 simple extension auth (VERY recommended)
        "x-extension-token": extensionToken
      },
      body: JSON.stringify({
        summary: sanitized
      }),
      signal: abortSignal
    });

  } catch (err) {
    throw new Error(`proxy_unreachable: ${err?.message || String(err)}`);
  }

  if (!res.ok) {
    const t = await res.text().catch(() => "");
    throw new Error(`proxy_http_${res.status}: ${t.slice(0, 600)}`);
  }

  let json;
  try {
    json = await res.json();
  } catch {
    throw new Error("proxy_bad_json");
  }

  const text = json?.explanation?.trim();

  if (!text || looksLikeHtml(text)) {
    throw new Error("proxy_empty_or_unsafe_response");
  }

  return text.slice(0, 600);
}
