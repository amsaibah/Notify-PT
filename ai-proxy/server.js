// AI proxy: Extension -> this server (on your own computer) -> Gemini.
// Keeps the Gemini API key out of the extension.
//
// Security (see docs/accuracy-improvements.md, section 6):
//  - Listens on 127.0.0.1 only, so other devices on your network cannot reach it.
//  - Only browser extensions may call it (other websites are blocked by Origin).
//  - Requires a secret PROXY_TOKEN from .env (never hard-coded in the repo).
//  - Validates and size-limits input, rate-limits requests, hides upstream errors.

import express from "express";
import cors from "cors";
import dotenv from "dotenv";
import crypto from "node:crypto";
import { cleanSummary, buildPrompt, contradictsVerdict, finalizeAnswer } from "../ai/aiSafety.js";

// Kept for tests and backwards compatibility
export { contradictsVerdict };

dotenv.config();

const HOST = process.env.HOST || "127.0.0.1";
const PORT = Number(process.env.PORT) || 3000;
// gemini-2.5-flash-lite was retired for new users (Google, Dec 2026)
const DEFAULT_MODEL = "gemini-3.5-flash-lite";

// Optional: lock the proxy to one extension ID (shown on chrome://extensions)
const ALLOWED_EXTENSION_ID = (process.env.ALLOWED_EXTENSION_ID || "").trim();

// Secret shared with the extension. Must come from .env; if missing, generate one
// for this run and print it so the user can paste it into the popup settings.
let PROXY_TOKEN = (process.env.PROXY_TOKEN || "").trim();
if (PROXY_TOKEN.length < 16) {
  PROXY_TOKEN = crypto.randomBytes(24).toString("hex");
  console.warn(
    "\n[!] PROXY_TOKEN missing or too short in .env. Generated a temporary one for this run:\n" +
    `    ${PROXY_TOKEN}\n` +
    "    Put PROXY_TOKEN=<that value> in ai-proxy/.env and paste the same value into\n" +
    "    the extension popup (AI Settings > Token), otherwise it changes every restart.\n"
  );
}

const RATE_LIMIT_PER_MIN = Number(process.env.RATE_LIMIT_PER_MIN) || 20;
// Visited hostnames are browsing history: only log them when explicitly asked to
const LOG_HOSTNAMES = process.env.LOG_HOSTNAMES === "1";

const app = express();
app.disable("x-powered-by");

function nowIso() {
  return new Date().toISOString();
}

function makeReqId() {
  return crypto.randomBytes(6).toString("hex");
}

function isAllowedOrigin(origin) {
  if (!origin) return true; // non-browser clients (curl); the token still applies
  if (ALLOWED_EXTENSION_ID) return origin === `chrome-extension://${ALLOWED_EXTENSION_ID}`;
  return /^chrome-extension:\/\/[a-p]{32}$/.test(origin);
}

function tokenMatches(given) {
  const a = Buffer.from(String(given || ""));
  const b = Buffer.from(PROXY_TOKEN);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

// Defense in depth against DNS rebinding: only answer requests addressed to this machine
// by name (a rebinding attack arrives with the attacker's domain in the Host header).
const ALLOWED_HOST = /^(127\.0\.0\.1|localhost|\[::1\])(:\d+)?$/i;
app.use((req, res, next) => {
  res.set({
    "X-Content-Type-Options": "nosniff",
    "Cache-Control": "no-store",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
    "Referrer-Policy": "no-referrer"
  });
  if (!ALLOWED_HOST.test(req.headers.host || "")) return res.status(421).json({ explanation: "Misdirected request" });
  next();
});

// Block other websites server-side (CORS headers alone only stop the browser reading the reply)
app.use((req, res, next) => {
  if (!isAllowedOrigin(req.headers.origin)) {
    console.warn(`[${nowIso()}] Blocked request from origin ${String(req.headers.origin).slice(0, 100)}`);
    return res.status(403).json({ explanation: "Forbidden" });
  }
  next();
});

app.use(cors({
  origin: (origin, cb) => cb(null, isAllowedOrigin(origin)),
  methods: ["GET", "POST", "OPTIONS"],
  allowedHeaders: ["Content-Type", "x-extension-token"],
  maxAge: 86400
}));

app.use(express.json({ limit: "8kb" }));

// Request logging (no bodies, no tokens)
app.use((req, res, next) => {
  const rid = makeReqId();
  req._rid = rid;
  const start = Date.now();
  res.on("finish", () => {
    console.log(`[${nowIso()}] [${rid}] ${req.method} ${req.path} -> ${res.statusCode} (${Date.now() - start}ms)`);
  });
  next();
});

// Simple fixed-window rate limit (single local user, so one global counter is enough)
let windowStart = Date.now();
let windowCount = 0;
function rateLimited() {
  const now = Date.now();
  if (now - windowStart > 60_000) {
    windowStart = now;
    windowCount = 0;
  }
  windowCount++;
  return windowCount > RATE_LIMIT_PER_MIN;
}

// Input cleaning, prompt and answer checks are shared with the extension's built-in
// AI (ai/aiSafety.js), so both AI sources follow exactly the same rules.
function validateSummary(summary) {
  if (!summary || typeof summary !== "object") return null;
  return cleanSummary({
    hostname: summary.page?.hostname,
    level: summary.assessment?.level,
    score: summary.assessment?.score,
    reasons: summary.assessment?.reasons
  });
}

function modelName() {
  const m = (process.env.GEMINI_MODEL || DEFAULT_MODEL).trim();
  return /^[a-z0-9.-]{1,64}$/i.test(m) ? m : DEFAULT_MODEL;
}

/**
 * HEALTH CHECK
 */
app.get("/", (req, res) => {
  res.send("AI Proxy running...");
});

/**
 * SCAN ENDPOINT (the extension calls this)
 */
app.post("/scan", async (req, res) => {
  const rid = req._rid || "no-rid";

  if (!tokenMatches(req.headers["x-extension-token"])) {
    console.warn(`[${nowIso()}] [${rid}] Forbidden: bad x-extension-token`);
    return res.status(403).json({ explanation: "Forbidden" });
  }

  if (rateLimited()) {
    return res.status(429).json({ explanation: "Too many requests, try again in a minute." });
  }

  if (!process.env.GEMINI_API_KEY) {
    console.warn(`[${nowIso()}] [${rid}] Missing GEMINI_API_KEY in .env`);
    return res.status(500).json({ explanation: "Missing GEMINI_API_KEY in .env" });
  }

  const summary = validateSummary(req.body?.summary);
  if (!summary) {
    return res.status(400).json({ explanation: "Invalid request." });
  }

  console.log(`[${nowIso()}] [${rid}] /scan${LOG_HOSTNAMES ? ` host=${summary.hostname}` : ""} level=${summary.level} score=${summary.score ?? "—"}`);

  const models = [modelName(), DEFAULT_MODEL].filter((m, i, a) => a.indexOf(m) === i);
  const body = {
    contents: [{ role: "user", parts: [{ text: buildPrompt(summary) }] }],
    generationConfig: { temperature: 0.2, maxOutputTokens: 250 }
  };

  try {
    let data = null;
    for (const model of models) {
      const t0 = Date.now();
      const response = await fetch(
        `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent`,
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            // Key in a header, not the URL, so it does not end up in logs or error messages
            "x-goog-api-key": process.env.GEMINI_API_KEY
          },
          body: JSON.stringify(body),
          signal: AbortSignal.timeout(20_000)
        }
      );
      console.log(`[${nowIso()}] [${rid}] Gemini model=${model} status=${response.status} (${Date.now() - t0}ms)`);

      if (response.ok) {
        data = await response.json().catch(() => ({}));
        break;
      }
      // Details stay in the server log; the client only gets a generic message
      const errText = await response.text().catch(() => "");
      console.warn(`[${nowIso()}] [${rid}] Gemini error ${response.status} (${model}): ${errText.slice(0, 500)}`);
    }

    if (!data) {
      return res.status(502).json({ explanation: "AI service error. Check the ai-proxy console for details." });
    }

    const rawText = String(data?.candidates?.[0]?.content?.parts?.[0]?.text || "");
    if (contradictsVerdict(summary.level, rawText)) {
      console.warn(`[${nowIso()}] [${rid}] Dropped AI answer that contradicts the ${summary.level} verdict`);
    }
    res.json({ explanation: finalizeAnswer(summary.level, rawText) || "No AI response." });
  } catch (err) {
    console.error(`[${nowIso()}] [${rid}] SCAN ERROR:`, err?.message || err);
    res.status(500).json({ explanation: "AI analysis failed." });
  }
});

app.listen(PORT, HOST, () => {
  console.log(`AI Proxy running on http://${HOST}:${PORT} (local only)`);
  console.log(
    `[${nowIso()}] Config: GEMINI_MODEL=${modelName()} ` +
    `GEMINI_API_KEY=${process.env.GEMINI_API_KEY ? "(set)" : "(missing)"} ` +
    `ALLOWED_EXTENSION_ID=${ALLOWED_EXTENSION_ID || "(any extension)"} ` +
    `RATE_LIMIT_PER_MIN=${RATE_LIMIT_PER_MIN} LOG_HOSTNAMES=${LOG_HOSTNAMES ? "on" : "off"}`
  );
});

process.on("unhandledRejection", (reason) => {
  console.error(`[${nowIso()}] UnhandledRejection:`, reason);
});
