import { assessPhishingRisk } from "./rules/phishingRules.js";
import { analyzeUrl, KNOWN_BRANDS } from "./rules/urlChecks.js";
import { getSecurityRiskExplanation } from "./ai/geminiClient.js";
import { assessEmail, headerSignals, parseAddress } from "./rules/emailChecks.js";

const WARNING_COOLDOWN_MS = 10 * 60 * 1000;

const NOTIFY_ICON_DATA_URL =
  "data:image/svg+xml;charset=utf-8," +
  encodeURIComponent(
    `<svg xmlns="http://www.w3.org/2000/svg" width="128" height="128" viewBox="0 0 128 128">
      <rect width="128" height="128" rx="24" fill="#0b1220"/>
      <path d="M64 16l34 14v30c0 28-18 48-34 52C48 108 30 88 30 60V30l34-14z" fill="#1a73e8"/>
      <path d="M64 32l22 9v19c0 19-12 33-22 36-10-3-22-17-22-36V41l22-9z" fill="#e8eefc" opacity="0.20"/>
      <path d="M58 66l-8-8 5-5 3 3 15-15 5 5-20 20z" fill="#e8eefc"/>
    </svg>`
  );

// Preferences sync across the user's Chrome profiles; the proxy token is a secret,
// so it is kept in chrome.storage.local (this device only, not synced to Google).
async function getConfig() {
  const prefs = await chrome.storage.sync.get({
    geminiEnabled: true,
    aiSource: "",
    aiProxyEnabled: false,
    aiProxyUrl: "http://localhost:3000/scan"
  });
  const { aiProxyToken } = await chrome.storage.local.get({ aiProxyToken: "" });
  // Same rule as the popup: older installs with a proxy token keep using the proxy
  const aiSource = prefs.aiSource || (prefs.aiProxyEnabled && aiProxyToken ? "proxy" : "builtin");
  return { ...prefs, aiSource, aiProxyToken };
}

chrome.runtime.onInstalled.addListener(async () => {
  // Older versions could store a raw Gemini API key in sync storage (unencrypted,
  // synced to the Google account) and used a public default token. Remove both.
  try {
    await chrome.storage.sync.remove("geminiApiKey");
    // Old shared state object (replaced by one key per tab)
    await chrome.storage.local.remove("tabRiskState");
    await chrome.storage.session.remove("tabRiskState");
    // Move a token saved by older versions out of sync storage (drop the old public default)
    const { aiProxyToken } = await chrome.storage.sync.get({ aiProxyToken: "" });
    if (aiProxyToken && aiProxyToken !== "blue-team-ploy") await chrome.storage.local.set({ aiProxyToken });
    await chrome.storage.sync.remove("aiProxyToken");
  } catch {
    // ignore
  }
});

// ===== Per-tab state =====
// Each tab has its own storage key ("tab:<id>"), and every read-modify-write of a
// tab's entry runs through that tab's queue. Previously all tabs shared one object
// and the popup wrote to it too, so concurrent writes could silently drop each
// other's changes (e.g. "Dismiss 10 minutes" being lost).
const DISMISS_MS = 10 * 60 * 1000;
const tabKey = (tabId) => `tab:${tabId}`;

async function getTab(tabId) {
  const key = tabKey(tabId);
  try {
    return (await chrome.storage.session.get(key))[key] || null;
  } catch {
    return (await chrome.storage.local.get(key))[key] || null;
  }
}

async function setTab(tabId, entry) {
  const item = { [tabKey(tabId)]: entry };
  try {
    await chrome.storage.session.set(item);
  } catch {
    await chrome.storage.local.set(item);
  }
}

async function removeTab(tabId) {
  const key = tabKey(tabId);
  try {
    await chrome.storage.session.remove(key);
  } catch {
    // ignore
  }
  await chrome.storage.local.remove(key).catch(() => {});
}

// Serialize work per tab: several scans per page used to run concurrently and
// overwrite each other's state (which also broke the notification cooldown).
const queues = new Map();
function enqueue(tabId, fn) {
  const prev = queues.get(tabId) || Promise.resolve();
  const next = prev.catch(() => {}).then(fn);
  queues.set(tabId, next);
  return next;
}

// Queued read-modify-write of one tab's entry. fn returns the new entry (or null to skip).
function updateTab(tabId, fn) {
  return enqueue(tabId, async () => {
    const cur = await getTab(tabId);
    const next = fn(cur);
    if (next) await setTab(tabId, next);
    return next || cur;
  });
}

function badgeForLevel(level) {
  if (level === "high") return { text: "!", color: "#d93025" };
  if (level === "medium") return { text: "?", color: "#f29900" };
  return { text: "", color: "#1a73e8" };
}

async function setBadge(tabId, level) {
  const b = badgeForLevel(level);
  await chrome.action.setBadgeText({ tabId, text: b.text });
  await chrome.action.setBadgeBackgroundColor({ tabId, color: b.color });
}

// Returns true if a notification was shown (caller records lastWarnAt)
async function maybeNotify(tabId, hostname, assessment, lastWarnAt) {
  const now = Date.now();
  if (assessment.level !== "high") return false;
  if (now - (lastWarnAt || 0) < WARNING_COOLDOWN_MS) return false;

  try {
    await chrome.notifications.create(`warn:${tabId}:${now}`, {
      type: "basic",
      iconUrl: NOTIFY_ICON_DATA_URL,
      title: "Security Warning",
      message:
        `Potential phishing detected.\n` +
        `Site: ${hostname}\n` +
        `Risk: HIGH`,
      priority: 2
    });
  } catch (err) {
    // Never block scanning/AI because of notification failures.
    console.warn("Notification failed:", err);
  }
  return true;
}

async function callAiDetailed(summary) {
  const { geminiEnabled, aiSource, aiProxyUrl, aiProxyToken } = await getConfig();
  if (!geminiEnabled) return { text: null, error: "disabled" };
  // The built-in Chrome model can't run in a service worker: the popup handles that source
  if (aiSource !== "proxy") return { text: null, error: "builtin_source" };

  try {
    const text = await getSecurityRiskExplanation(summary, {
      proxyUrl: aiProxyUrl,
      extensionToken: aiProxyToken
    });
    return { text, error: null };
  } catch (err) {
    const msg = err?.message || String(err);
    console.warn("AI proxy call failed:", msg);
    return { text: null, error: msg };
  }
}

// Store AI advice only if the tab is still on the same site
function saveAdvice(tabId, hostname, text) {
  return updateTab(tabId, cur =>
    cur && cur.hostname === hostname ? { ...cur, geminiAdvice: text, updatedAt: Date.now() } : null
  );
}

// Brand names that appear as whole words in the page title
function brandsInTitle(title) {
  const t = String(title || "").toLowerCase();
  return Object.keys(KNOWN_BRANDS).filter(b => new RegExp(`(^|[^a-z])${b}([^a-z]|$)`).test(t));
}

// ===== Login forms inside iframes =====
// content.js runs in every frame. Frames report only their input fields; they are
// merged into the tab's result and always scored with the TOP page's address, so an
// innocent-looking page can't hide a credential form in an iframe.
const FIELD_FLAGS = ["hasPasswordField", "hasCardField", "hasOtpField", "hasSensitiveInputs",
  "formActionExternal", "formActionInsecure"];
const MAX_FRAMES = 20;

function pickFields(f = {}) {
  const o = {};
  for (const k of FIELD_FLAGS) o[k] = !!f[k];
  o.formActionDomain = String(f.formActionDomain || "").slice(0, 253);
  return o;
}

function mergeFields(top = {}, frames = {}) {
  const out = { ...top };
  for (const f of Object.values(frames)) {
    for (const k of FIELD_FLAGS) if (f?.[k]) out[k] = true;
    if (f?.formActionExternal && !out.formActionDomain) out.formActionDomain = f.formActionDomain;
  }
  return out;
}

// Runs inside the tab's queue (see the message listener)
async function handleSignals(tabId, sender, incoming) {
  const isTop = !sender.frameId;
  const prev = (await getTab(tabId)) || {};
  const pageUrl = isTop ? (sender.url || sender.tab?.url || "") : (sender.tab?.url || prev.pageUrl || "");
  const url = analyzeUrl(pageUrl) || {};
  const hostname = url.hostname || (isTop ? incoming.page?.hostname : prev.hostname) || "unknown";
  // Keep cooldown/dismiss/frame info while on the same site; reset when the site changes.
  const sameSite = prev.hostname === hostname;

  const frameFields = sameSite ? { ...(prev.frameFields || {}) } : {};
  let topRaw;
  if (isTop) {
    topRaw = {
      page: { title: String(incoming.page?.title || "").slice(0, 150), protocol: incoming.page?.protocol },
      fields: incoming.fields || {},
      links: incoming.links || {},
      keywords: incoming.keywords || {}
    };
  } else {
    const ff = pickFields(incoming.fields);
    const relevant = ff.hasPasswordField || ff.hasCardField || ff.hasOtpField;
    if (relevant) frameFields[sender.frameId] = ff;
    else delete frameFields[sender.frameId];
    const keys = Object.keys(frameFields);
    if (keys.length > MAX_FRAMES) delete frameFields[keys[0]];

    topRaw = sameSite ? prev.topRaw : null;
    if (!topRaw) {
      // The top page hasn't reported yet: remember the frame, score when it does
      await setTab(tabId, { ...(sameSite ? prev : {}), hostname, pageUrl, frameFields });
      return { assessment: null, suppressed: false };
    }
  }
  const raw = { ...topRaw, fields: mergeFields(topRaw.fields, frameFields) };

  const signals = {
    ...raw,
    url,
    page: {
      hostname,
      protocol: url.protocol || raw.page?.protocol,
      titleBrands: brandsInTitle(raw.page?.title)
    }
  };

  const assessment = assessPhishingRisk(signals);

  const suppressed = !!(sameSite && prev.suppressUntil && Date.now() < prev.suppressUntil);

  const entry = {
    hostname,
    email: sameSite ? prev.email : undefined,
    pageUrl,
    topRaw,
    frameFields,
    assessment,
    lastWarnAt: sameSite ? prev.lastWarnAt : undefined,
    suppressUntil: sameSite ? prev.suppressUntil : undefined,
    geminiAdvice: sameSite && prev.assessment?.score === assessment.score ? prev.geminiAdvice : undefined,
    signalsSummary: {
      page: { hostname, protocol: signals.page.protocol },
      fields: {
        hasPasswordField: !!raw.fields?.hasPasswordField,
        hasSensitiveInputs: !!(raw.fields?.hasSensitiveInputs || raw.fields?.hasCardField),
        formActionExternal: !!(raw.fields?.formActionExternal || raw.fields?.formActionInsecure)
      },
      keywords: {
        totalKeywordHits: Number(raw.keywords?.totalKeywordHits || 0)
      },
      downloads: {
        suspiciousDownloadLinks: Number(raw.links?.executableLinks || 0)
      }
    },
    updatedAt: Date.now()
  };

  await setBadge(tabId, badgeLevel(entry));
  if (!suppressed && await maybeNotify(tabId, hostname, assessment, entry.lastWarnAt)) {
    entry.lastWarnAt = Date.now();
  }
  await setTab(tabId, entry);

  if (assessment.level === "high" && !entry.geminiAdvice) {
    // Don't block the page's response on the AI call; the write is queued separately.
    callAiDetailed({ page: { hostname }, assessment }).then(({ text }) => {
      if (text) saveAdvice(tabId, hostname, text);
    });
  }

  return { assessment, suppressed };
}

chrome.tabs.onRemoved.addListener((tabId) => {
  enqueue(tabId, () => removeTab(tabId)).finally(() => queues.delete(tabId));
});

// Messages that read or change other tabs' data may only come from our own popup,
// never from a content script (which runs inside untrusted web pages).
function isFromPopup(sender) {
  return sender.id === chrome.runtime.id &&
    !sender.tab &&
    typeof sender.url === "string" &&
    sender.url.startsWith(chrome.runtime.getURL("popup/"));
}

function isFromGmail(sender) {
  return sender.id === chrome.runtime.id &&
    typeof sender.tab?.id === "number" &&
    !sender.frameId &&
    typeof sender.url === "string" &&
    sender.url.startsWith("https://mail.google.com/");
}

// The badge shows the worse of the page result and the open email's result (Gmail)
const LEVEL_RANK = { low: 0, medium: 1, high: 2 };
function badgeLevel(entry) {
  const page = entry?.assessment?.level || "low";
  const mail = entry?.email?.level || "low";
  return (LEVEL_RANK[mail] || 0) > (LEVEL_RANK[page] || 0) ? mail : page;
}

async function handleEmailStatus(tabId, status) {
  const level = ["low", "medium", "high"].includes(status?.level) ? status.level : null;
  const email = level ? {
    level,
    sender: String(status.sender || "").slice(0, 320),
    reason: String(status.reason || "").slice(0, 300)
  } : undefined;

  const entry = await updateTab(tabId, cur => ({ ...(cur || {}), email, updatedAt: Date.now() }));
  await setBadge(tabId, badgeLevel(entry));

  // HIGH-risk email: a Chrome notification can't be faked by the email's HTML
  if (email?.level === "high") {
    const key = `${email.sender}|${email.reason}`;
    if (notifiedEmails.get(tabId) !== key) {
      notifiedEmails.set(tabId, key);
      chrome.notifications.create(`email:${tabId}:${Date.now()}`, {
        type: "basic",
        iconUrl: NOTIFY_ICON_DATA_URL,
        title: "Phishing email warning",
        message: `The email from ${email.sender} looks like phishing.\n${email.reason}`,
        priority: 2
      }).catch?.(() => {});
    }
  }
}
const notifiedEmails = new Map();

function handleEmailSignals(email) {
  const raw = typeof email.rawHeaders === "string" ? email.rawHeaders.slice(0, 64 * 1024) : "";
  const fromHeaders = raw ? headerSignals(raw) : null;
  // The From shown in Gmail's page is the fallback when headers could not be loaded
  const domFrom = parseAddress(`${String(email.from?.name || "").slice(0, 200)} <${String(email.from?.address || "").slice(0, 320)}>`);
  const imitatesExtension = email.imitatesExtension === true;
  const links = (Array.isArray(email.links) ? email.links : []).slice(0, 300).map(l => ({
    href: String(l?.href || "").slice(0, 2048),
    text: String(l?.text || "").slice(0, 200)
  }));

  return assessEmail({
    from: fromHeaders?.from?.address ? fromHeaders.from : domFrom,
    replyTo: fromHeaders?.replyTo || null,
    returnPath: fromHeaders?.returnPath || null,
    auth: fromHeaders?.auth?.source ? fromHeaders.auth : null,
    links,
    imitatesExtension
  });
}

const POPUP_MESSAGES = new Set(["GET_TAB_STATE", "REQUEST_GEMINI_ADVICE", "DISMISS_TAB", "SAVE_AI_ADVICE"]);

async function handlePopupMessage(msg) {
  const tabId = msg?.tabId;
  if (!Number.isInteger(tabId)) return { ok: false, error: "missing_tab" };

  if (msg.type === "GET_TAB_STATE") {
    return { ok: true, entry: await getTab(tabId) };
  }

  if (msg.type === "DISMISS_TAB") {
    const entry = await updateTab(tabId, cur =>
      cur ? { ...cur, suppressUntil: Date.now() + DISMISS_MS } : null
    );
    return { ok: true, entry };
  }

  if (msg.type === "SAVE_AI_ADVICE") {
    // Explanation written by Chrome's built-in model in the popup (already checked there
    // with ai/aiSafety.js). Stored only if the tab is still on the same site.
    const text = typeof msg.text === "string" ? msg.text.trim().slice(0, 1000) : "";
    if (!text || typeof msg.hostname !== "string") return { ok: false, error: "bad_request" };
    const saved = await saveAdvice(tabId, msg.hostname, text);
    return { ok: true, entry: saved };
  }

  // REQUEST_GEMINI_ADVICE
  const entry = await getTab(tabId);
  if (!entry?.hostname || !entry?.assessment) return { ok: false, error: "no_scan_data" };

  const out = await callAiDetailed({ page: { hostname: entry.hostname }, assessment: entry.assessment });
  if (!out.text) return { ok: false, error: "no_ai_response", details: out.error };

  const saved = await saveAdvice(tabId, entry.hostname, out.text);
  return { ok: true, advice: out.text, entry: saved };
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (POPUP_MESSAGES.has(msg?.type)) {
    if (!isFromPopup(sender)) {
      sendResponse({ ok: false, error: "forbidden" });
      return;
    }
    handlePopupMessage(msg)
      .then(sendResponse)
      .catch(err => {
        console.warn(`${msg.type} failed:`, err);
        sendResponse({ ok: false, error: "internal_error" });
      });
    return true;
  }

  if (msg?.type === "email_signals") {
    // Only from gmail.js running in Gmail's top frame. The email data is checked here and
    // sent straight back: it is never stored, logged or sent outside the browser.
    if (!isFromGmail(sender)) return;
    try {
      sendResponse({ ok: true, result: handleEmailSignals(msg.email || {}) });
    } catch (err) {
      console.warn("Email check failed:", err);
      sendResponse({ ok: false });
    }
    return;
  }

  if (msg?.type === "email_status") {
    if (!isFromGmail(sender)) return;
    // Not wrapped in enqueue(): handleEmailStatus uses updateTab, which queues itself
    handleEmailStatus(sender.tab.id, msg.status).catch(err => console.warn("Email status failed:", err));
    return;
  }

  if (msg?.type !== "phishing_signals") return;

  const tabId = sender.tab?.id;
  if (typeof tabId !== "number") return;

  // Frames are accepted too: handleSignals merges their input fields into the tab's
  // result (scored with the top page's address) instead of overwriting it.
  enqueue(tabId, () => handleSignals(tabId, sender, msg.signals || {}))
    .then(sendResponse)
    .catch(err => {
      console.warn("Processing phishing signals failed:", err);
      sendResponse(null);
    });
  return true;
});
