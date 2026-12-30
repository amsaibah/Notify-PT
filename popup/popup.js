import { cleanSummary, buildPrompt, finalizeAnswer } from "../ai/aiSafety.js";

(() => {
  // Preferences sync; the proxy token is a secret and stays on this device (storage.local).
  // AI source: "builtin" = Chrome's on-device model (default, free, private),
  //            "proxy"   = the optional ai-proxy server with the user's own Gemini key.
  async function getConfig() {
    const prefs = await chrome.storage.sync.get({
      geminiEnabled: true,
      aiSource: "",
      aiProxyEnabled: false,
      aiProxyUrl: "http://localhost:3000/scan"
    });
    const { aiProxyToken } = await chrome.storage.local.get({ aiProxyToken: "" });
    // Installs set up before the source choice existed keep using their proxy
    const aiSource = prefs.aiSource || (prefs.aiProxyEnabled && aiProxyToken ? "proxy" : "builtin");
    return { ...prefs, aiSource, aiProxyToken };
  }

  async function setConfig(next) {
    const { aiProxyToken, ...prefs } = next;
    await chrome.storage.sync.set({ ...prefs, aiProxyEnabled: prefs.aiSource === "proxy" });
    await chrome.storage.local.set({ aiProxyToken: aiProxyToken || "" });
  }

  // ===== Chrome's built-in AI (Prompt API, Gemini Nano on this device) =====
  // Only English is supported for output today (Chrome also supports ja/es/de/fr; not Thai).
  const LM_OPTS = {
    expectedInputs: [{ type: "text", languages: ["en"] }],
    expectedOutputs: [{ type: "text", languages: ["en"] }]
  };

  async function builtinAvailability() {
    if (typeof LanguageModel === "undefined") return "unsupported";
    try {
      return await LanguageModel.availability(LM_OPTS);
    } catch {
      return "unavailable";
    }
  }

  const BUILTIN_STATUS = {
    unsupported: "Built-in AI needs desktop Chrome 138 or newer. Use the AI proxy instead, or rely on the risk level and advice above.",
    unavailable: "Built-in AI isn't available on this device. It needs 22 GB of free disk space and a graphics card with more than 4 GB of memory (or 16 GB RAM and 4+ CPU cores).",
    downloadable: "Built-in AI: needs a one-time model download (several GB). Click Ask AI to start it.",
    downloading: "Built-in AI: downloading the model...",
    available: "Built-in AI: ready. It runs on this device, so nothing is sent online."
  };

  /**
   * Explain a scan result with the on-device model.
   * interactive=false (automatic use) never starts a model download.
   * Returns the text, or null (with a toast when interactive).
   */
  async function builtinExplain(entry, { interactive }) {
    const avail = await builtinAvailability();
    if (avail === "unsupported" || avail === "unavailable") {
      if (interactive) showToast(BUILTIN_STATUS[avail], 5200);
      return null;
    }
    if (!interactive && avail !== "available") return null;

    const summary = cleanSummary({
      hostname: entry?.hostname,
      level: entry?.assessment?.level,
      score: entry?.assessment?.score,
      reasons: entry?.assessment?.reasons
    });
    if (!summary) return null;

    let session;
    try {
      session = await LanguageModel.create({
        ...LM_OPTS,
        monitor(m) {
          m.addEventListener("downloadprogress", (e) => {
            showToast(`Downloading Chrome's AI model (one time)... ${Math.round(e.loaded * 100)}%`, 0);
          });
        }
      });
    } catch (err) {
      if (interactive) {
        showToast(err?.name === "NotAllowedError"
          ? "Click Ask AI again to start the AI model download."
          : `Built-in AI couldn't start: ${String(err?.message || err).slice(0, 100)}`, 4200);
      }
      return null;
    }
    try {
      if (interactive) showToast("Asking Chrome's built-in AI...", 0);
      const out = await session.prompt(buildPrompt(summary), { signal: AbortSignal.timeout(60000) });
      return finalizeAnswer(summary.level, out) || null;
    } finally {
      session.destroy?.();
    }
  }

  async function getActiveTabId() {
    try {
      const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
      return tabs?.[0]?.id ?? null;
    } catch {
      return null;
    }
  }

  async function getActiveTab() {
    try {
      const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
      return tabs?.[0] || null;
    } catch {
      return null;
    }
  }

  async function getLatestEntryFromBackground(tabId) {
    try {
      const res = await chrome.runtime.sendMessage({ type: "GET_TAB_STATE", tabId });
      if (!res?.ok) return null;
      return res.entry || null;
    } catch {
      return null;
    }
  }

  // Same rule as ai/geminiClient.js: HTTPS anywhere, plain HTTP only on this computer
  function isSafeProxyUrl(raw) {
    try {
      const u = new URL(String(raw || ""));
      if (u.username || u.password) return false;
      if (u.protocol === "https:") return true;
      return u.protocol === "http:" && ["localhost", "127.0.0.1", "[::1]"].includes(u.hostname);
    } catch {
      return false;
    }
  }

  // The setup hint is only useful until a token has been saved
  // The proxy setup hint is only useful while using the proxy without a saved token
  function updateSetupHint(token, source = $("aiSource")?.value) {
    $("settingsHint")?.classList.toggle("hidden", source !== "proxy" || !!token);
  }

  async function updateSourceUI(source, token) {
    $("proxySettings")?.classList.toggle("hidden", source !== "proxy");
    // Source and Enable AI save themselves; Save is only for the proxy URL and token
    $("btnSaveGemini")?.classList.toggle("hidden", source !== "proxy");
    updateSetupHint(token, source);
    const status = $("aiStatus");
    if (!status) return;
    status.textContent = source === "builtin" ? BUILTIN_STATUS[await builtinAvailability()] || "" : "";
    status.classList.toggle("hidden", source !== "builtin");
  }

  function isRestrictedUrl(url) {
    const u = String(url || "");
    return (
      u.startsWith("chrome://") ||
      u.startsWith("edge://") ||
      u.startsWith("about:") ||
      u.startsWith("chrome-extension://") ||
      u.startsWith("view-source:")
    );
  }

  const $ = (id) => document.getElementById(id);

  function setRiskBadge(level) {
    const el = $("riskLevel");
    if (!el) return;
    el.textContent = (level || "unknown").toUpperCase();
    el.dataset.level = level || "unknown";
  }

  function pad2(n) {
    return String(n).padStart(2, "0");
  }

  function formatTime(ts) {
    if (!ts || !Number.isFinite(Number(ts))) return "—";
    const d = new Date(Number(ts));
    return `${pad2(d.getHours())}:${pad2(d.getMinutes())}:${pad2(d.getSeconds())}`;
  }

  function toEnglishLevel(level) {
    if (level === "high") return "High";
    if (level === "medium") return "Medium";
    if (level === "low") return "Low";
    return "Unknown";
  }

  function toThaiLevel(level) {
    if (level === "high") return "สูง";
    if (level === "medium") return "ปานกลาง";
    if (level === "low") return "ต่ำ";
    return "ไม่ทราบ";
  }

  function defaultAdvice(level, summary) {
    const lines = [];
    const s = summary || {};
    const protocol = s?.page?.protocol;
    const hasPw = !!s?.fields?.hasPasswordField;
    const hasSensitive = !!s?.fields?.hasSensitiveInputs;
    const formExt = !!s?.fields?.formActionExternal;
    const keywordHits = Number(s?.keywords?.totalKeywordHits || 0);
    const downloads = Number(s?.downloads?.suspiciousDownloadLinks || 0);

    if (level === "high") {
      lines.push("- Stop: Do NOT enter passwords, OTP, or financial information.");
      lines.push("- Verify the domain name carefully before logging in.");
      if (protocol === "http:") lines.push("- This page does not use HTTPS.");
      if (formExt) lines.push("- Form submits data to an external domain.");
      if (downloads > 0) lines.push("- Suspicious download links detected.");
    }
    else if (level === "medium") {
      lines.push("- Be cautious when entering sensitive information.");
      if (hasPw || hasSensitive) lines.push("- Login or sensitive forms detected.");
      if (keywordHits > 0) lines.push("- Urgency or threatening language detected.");
      if (downloads > 0) lines.push("- Suspicious download links present.");
    }
    else {
      lines.push("- No major threats detected.");
      lines.push("- Always verify domains before entering sensitive data.");
    }

    if (lines.length === 0) return "—";
    return lines.join("\n");
  }

  function pill(text, variant) {
    const el = document.createElement("span");
    el.className = `pill ${variant}`;
    el.textContent = text;
    return el;
  }

  function card(title, valueText, pillEl) {
    const el = document.createElement("div");
    el.className = "card";

    const t = document.createElement("div");
    t.className = "cardTitle";
    t.textContent = title;

    const v = document.createElement("div");
    v.className = "cardValue";

    const left = document.createElement("span");
    left.textContent = valueText;
    v.appendChild(left);
    if (pillEl) v.appendChild(pillEl);

    el.appendChild(t);
    el.appendChild(v);
    return el;
  }

  function showToast(message, timeoutMs = 2600) {
    const el = $("toast");
    if (!el) return;
    el.textContent = message;
    el.classList.remove("hidden");
    window.clearTimeout(showToast._t);

    // If timeoutMs is 0/falsey, keep it visible until next call.
    if (!timeoutMs) return;

    showToast._t = window.setTimeout(() => {
      el.classList.add("hidden");
    }, timeoutMs);
  }

  function hideToast() {
    const el = $("toast");
    if (!el) return;
    window.clearTimeout(showToast._t);
    el.classList.add("hidden");
  }

  function render(entry) {
    const hostname = entry?.hostname || "unknown";
    const assessment = entry?.assessment || {};
    const level = assessment.level || "unknown";
    const score = Number.isFinite(assessment.score) ? assessment.score : null;
    const reasons = Array.isArray(assessment.reasons) ? assessment.reasons : [];
    const updatedAt = entry?.updatedAt;

    // In Gmail, the open email's result (from gmail.js) can be worse than the page's
    const email = entry?.email;
    const rank = { low: 0, medium: 1, high: 2 };
    const shownLevel = email && rank[email.level] > (rank[level] ?? 0) ? email.level : level;

    $("hostname").textContent = hostname;
    setRiskBadge(shownLevel);
    $("score").textContent = score ?? "—";
    $("updatedAt").textContent = formatTime(updatedAt);

    // Checks dashboard
    const checksEl = $("checks");
    if (checksEl) {
      checksEl.innerHTML = "";
      const summary = entry?.signalsSummary || {};

      const protocol = summary?.page?.protocol || "—";
      const isHttps = protocol === "https:";
      checksEl.appendChild(
        card(
          "Connection",
          isHttps ? "HTTPS" : (protocol === "http:" ? "HTTP" : "Unknown"),
          pill(isHttps ? "OK" : "Warning", isHttps ? "ok" : "warn")
        )
      );

      // A password box alone is normal (every real login page has one). It only
      // matters when the page also looks suspicious, which is how the score works too.
      const risky = shownLevel === "medium" || shownLevel === "high";
      const hasPw = !!summary?.fields?.hasPasswordField;
      checksEl.appendChild(
        card(
          "Password Field",
          hasPw ? "Detected" : "Not Found",
          hasPw && risky ? pill("Warning", "warn") : pill("OK", "ok")
        )
      );

      const hasSensitive = !!summary?.fields?.hasSensitiveInputs;
      checksEl.appendChild(
        card(
          "Sensitive Inputs",
          hasSensitive ? "Form Present" : "Not Found",
          hasSensitive && risky ? pill("Warning", "warn") : pill("OK", "ok")
        )
      );

      const formExt = !!summary?.fields?.formActionExternal;
      checksEl.appendChild(
        card(
          "External Form",
          formExt ? "Detected" : "Not Found",
          pill(formExt ? "Danger" : "OK", formExt ? "danger" : "ok")
        )
      );

      const keywordHits = Number(summary?.keywords?.totalKeywordHits || 0);
      checksEl.appendChild(
        card(
          "Threat / Urgency Phrases",
          keywordHits ? `${keywordHits} hits` : "None",
          pill(keywordHits ? "Warning" : "OK", keywordHits ? "warn" : "ok")
        )
      );

      const downloads = Number(summary?.downloads?.suspiciousDownloadLinks || 0);
      checksEl.appendChild(
        card(
          "Executable Downloads",
          downloads ? `${downloads} links` : "None",
          pill(downloads ? "Warning" : "OK", downloads ? "warn" : "ok")
        )
      );
    }

    const reasonsEl = $("reasons");
    reasonsEl.innerHTML = "";
    if (email && email.level !== "low") {
      const li = document.createElement("li");
      li.textContent = `Open email (${email.level.toUpperCase()}) from ${email.sender}: ${email.reason}`;
      reasonsEl.appendChild(li);
    } else if (reasons.length === 0) {
      reasonsEl.innerHTML = "<li>No warning signs found</li>";
    } else {
      reasons.slice(0, 6).forEach(r => {
        const li = document.createElement("li");
        li.textContent = r;
        reasonsEl.appendChild(li);
      });
    }

    const adviceText = defaultAdvice(shownLevel, entry?.signalsSummary);
    $("advice").textContent = adviceText;

    const aiAdviceWrap = $("aiAdviceWrap");
    const aiAdvice = entry?.geminiAdvice || "";
    if (aiAdviceWrap && $("aiAdvice")) {
      if (aiAdvice) {
        aiAdviceWrap.classList.remove("hidden");
        $("aiAdvice").textContent = aiAdvice;
      } else {
        aiAdviceWrap.classList.add("hidden");
        $("aiAdvice").textContent = "";
      }
    }

    const suppressed = entry?.suppressUntil && Date.now() < entry.suppressUntil;
    $("suppressed").textContent = suppressed
      ? "Warnings temporarily dismissed for this tab (10 minutes)"
      : `Risk Level: ${toEnglishLevel(level)}`
  }

  function buildReport(entry) {
    const hostname = entry?.hostname || "unknown";
    const assessment = entry?.assessment || {};
    const level = assessment.level || "unknown";
    const score = Number.isFinite(assessment.score) ? assessment.score : "—";
    const reasons = Array.isArray(assessment.reasons) ? assessment.reasons : [];
    const updatedAt = formatTime(entry?.updatedAt);
    const s = entry?.signalsSummary || {};

    const lines = [];
    lines.push("AI Blue Team – รายงานสรุปความปลอดภัย");
    lines.push(`ไซต์: ${hostname}`);
    lines.push(`ความเสี่ยง: ${toThaiLevel(level)} (${String(level).toUpperCase()})`);
    lines.push(`คะแนน: ${score}`);
    lines.push(`อัปเดต: ${updatedAt}`);
    lines.push("");
    lines.push("สรุปเช็ค:");
    lines.push(`- โปรโตคอล: ${s?.page?.protocol || "—"}`);
    lines.push(`- ช่องรหัสผ่าน: ${s?.fields?.hasPasswordField ? "พบ" : "ไม่พบ"}`);
    lines.push(`- ฟอร์มข้อมูลสำคัญ: ${s?.fields?.hasSensitiveInputs ? "พบ" : "ไม่พบ"}`);
    lines.push(`- ฟอร์มส่งออกนอกโดเมน: ${s?.fields?.formActionExternal ? "พบ" : "ไม่พบ"}`);
    lines.push(`- คำเร่งด่วน/ข่มขู่: ${Number(s?.keywords?.totalKeywordHits || 0)}`);
    lines.push(`- ลิงก์ดาวน์โหลดเสี่ยง: ${Number(s?.downloads?.suspiciousDownloadLinks || 0)}`);
    lines.push("");
    lines.push("สัญญาณที่ตรวจพบ:");
    if (reasons.length === 0) {
      lines.push("- (ไม่มี)");
    } else {
      reasons.slice(0, 10).forEach(r => lines.push(`- ${r}`));
    }
    if (entry?.geminiAdvice) {
      lines.push("");
      lines.push("AI อธิบายความเสี่ยง:");
      lines.push(entry.geminiAdvice);
    }
    return lines.join("\n");
  }

  async function copyToClipboard(text) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      try {
        const ta = document.createElement("textarea");
        ta.value = text;
        ta.setAttribute("readonly", "true");
        ta.style.position = "fixed";
        ta.style.left = "-9999px";
        document.body.appendChild(ta);
        ta.select();
        const ok = document.execCommand("copy");
        document.body.removeChild(ta);
        return ok;
      } catch {
        return false;
      }
    }
  }

  // All state changes go through the background (one queue per tab), so the popup
  // and the scanner can no longer overwrite each other's updates.
  async function dismissForTab(tabId) {
    const res = await chrome.runtime.sendMessage({ type: "DISMISS_TAB", tabId });
    return res?.ok ? res.entry : null;
  }

  async function init() {
    const activeTab = await getActiveTab();
    const tabId = activeTab?.id ?? null;
    if (!tabId) return render(null);

    render(await getLatestEntryFromBackground(tabId));

    // Load AI settings
    try {
      const cfg = await getConfig();
      if ($("geminiEnabled")) $("geminiEnabled").checked = !!cfg.geminiEnabled;
      if ($("aiSource")) $("aiSource").value = cfg.aiSource;
      if ($("aiProxyUrl")) $("aiProxyUrl").value = cfg.aiProxyUrl || "http://localhost:3000/scan";
      if ($("aiProxyToken")) $("aiProxyToken").value = cfg.aiProxyToken || "";
      await updateSourceUI(cfg.aiSource, cfg.aiProxyToken);
      $("geminiEnabled")?.addEventListener("change", async () => {
        const on = !!$("geminiEnabled").checked;
        await chrome.storage.sync.set({ geminiEnabled: on });
        showToast(on ? "AI explanations on" : "AI explanations off", 1800);
      });

      // Switching the source takes effect at once (no need to click Save); Ask AI
      // always uses the source that is shown
      $("aiSource")?.addEventListener("change", async () => {
        const aiSource = $("aiSource").value === "proxy" ? "proxy" : "builtin";
        await chrome.storage.sync.set({ aiSource, aiProxyEnabled: aiSource === "proxy" });
        await updateSourceUI(aiSource, $("aiProxyToken")?.value);
        showToast(aiSource === "proxy" ? "AI source: AI proxy" : "AI source: built-in Chrome AI", 1800);
      });

      // Risky page without an explanation yet: let the on-device model explain it
      // automatically (only if the model is already downloaded; never starts a download).
      const current = await getLatestEntryFromBackground(tabId);
      const lvl = current?.assessment?.level;
      if (cfg.geminiEnabled && cfg.aiSource === "builtin" && (lvl === "high" || lvl === "medium") && !current.geminiAdvice) {
        builtinExplain(current, { interactive: false })
          .then(text => text && saveAndShowAdvice(current, text))
          .catch(() => {});
      }
    } catch {
      // ignore
    }

    $("btnDismiss")?.addEventListener("click", async () => {
      const entry = await dismissForTab(tabId);
      render(entry || await getLatestEntryFromBackground(tabId));
      showToast("ปิดการเตือน 10 นาทีแล้ว");
    });

    $("btnContinue")?.addEventListener("click", () => window.close());

    // Ask the page to send fresh signals (injecting the scanner if the tab was opened
    // before the extension was reloaded) and wait for the new result.
    async function rescanTab() {
      const tab = await getActiveTab();
      const url = tab?.url || "";
      // Without the "tabs" permission, url is only visible for pages we can scan
      if (!url || isRestrictedUrl(url)) throw new Error("This tab can't be scanned (browser pages like chrome:// are off-limits)");

      const before = await getLatestEntryFromBackground(tabId);
      const beforeTs = Number(before?.updatedAt || 0);

      try {
        await chrome.tabs.sendMessage(tabId, { type: "REQUEST_PHISHING_SIGNALS" });
      } catch (e) {
        const msg = String(e?.message || e || "");
        if (!/Receiving end does not exist|Could not establish connection/i.test(msg)) throw e;
        // The tab existed before the extension (re)loaded: inject the scanner and retry once.
        await chrome.scripting.executeScript({ target: { tabId }, files: ["content.js"] });
        await chrome.tabs.sendMessage(tabId, { type: "REQUEST_PHISHING_SIGNALS" });
      }

      // Poll for the updated state (the background writes it after receiving signals)
      for (let i = 0; i < 12; i++) {
        await new Promise(r => setTimeout(r, 250));
        const entry = await getLatestEntryFromBackground(tabId);
        if (entry?.assessment && Number(entry.updatedAt || 0) > beforeTs) return entry;
      }
      return null;
    }

    // Store the explanation in the background (so it stays when the popup reopens) and show it
    async function saveAndShowAdvice(entry, text) {
      const res = await chrome.runtime.sendMessage({ type: "SAVE_AI_ADVICE", tabId, hostname: entry.hostname, text });
      render(res?.entry || { ...entry, geminiAdvice: text });
    }

    async function askBuiltin() {
      let entry = await getLatestEntryFromBackground(tabId);
      if (!entry?.assessment) {
        showToast("No scan result yet. Scanning this page first...", 0);
        entry = await rescanTab();
        if (!entry) {
          showToast("Couldn't scan this page. Refresh the page and try again.", 4200);
          return;
        }
        render(entry);
      }
      const text = await builtinExplain(entry, { interactive: true });
      if (!text) {
        $("aiStatus") && (await updateSourceUI("builtin", $("aiProxyToken")?.value));
        if ($("toast")?.textContent.startsWith("Asking")) showToast("Built-in AI didn't return an answer.", 3200);
        return;
      }
      await saveAndShowAdvice(entry, text);
      await updateSourceUI("builtin", $("aiProxyToken")?.value);
      showToast("AI explanation added", 2200);
    }

    async function askAi() {
      const cfg = await getConfig();
      if (!cfg.geminiEnabled) {
        showToast("AI is off: tick Enable AI in AI Settings.", 4200);
        return;
      }
      if (cfg.aiSource === "builtin") return askBuiltin();

      showToast("Asking AI...", 0);
      let res = await chrome.runtime.sendMessage({ type: "REQUEST_GEMINI_ADVICE", tabId });

      // No scan result yet (e.g. tab opened before the extension was reloaded): scan, then retry
      if (res?.error === "no_scan_data") {
        showToast("No scan result yet. Scanning this page first...", 0);
        const entry = await rescanTab();
        if (!entry) {
          showToast("Couldn't scan this page. Refresh the page and try again.", 4200);
          return;
        }
        render(entry);
        showToast("Asking AI...", 0);
        res = await chrome.runtime.sendMessage({ type: "REQUEST_GEMINI_ADVICE", tabId });
      }

      if (!res) {
        showToast("No reply from the extension. Reload it and make sure ai-proxy is running.", 4200);
      } else if (res.ok) {
        render(res.entry || await getLatestEntryFromBackground(tabId));
        showToast("AI explanation added", 2200);
      } else if (res.error === "no_ai_response") {
        const details = String(res.details || "").trim();
        showToast(details === "disabled"
          ? "AI is off: tick Enable AI in AI Settings."
          : details
            ? `AI failed: ${details.slice(0, 120)}`
            : "AI didn't answer. Check ai-proxy is running and the key in .env is valid.", 4200);
      } else {
        showToast(`AI failed (${res.error || "unknown error"})`, 3200);
      }
    }

    $("btnRescan")?.addEventListener("click", async () => {
      try {
        showToast("Rescanning...", 0);
        const updated = await rescanTab();
        if (!updated) {
          render(await getLatestEntryFromBackground(tabId));
          showToast("No new result yet. Try refreshing the page.", 4200);
          return;
        }
        render(updated);
        showToast("Scan updated", 2000);
        // With AI enabled, refresh the explanation for the new result too
        const cfg = await getConfig();
        if (cfg?.geminiEnabled) await askAi();
      } catch (err) {
        showToast(`Rescan failed: ${String(err?.message || err).slice(0, 120)}`, 4200);
      }
    });

    $("btnSaveGemini")?.addEventListener("click", async () => {
      try {
        const enabled = !!$("geminiEnabled")?.checked;
        const aiSource = $("aiSource")?.value === "proxy" ? "proxy" : "builtin";
        const proxyUrl = String($("aiProxyUrl")?.value || "").trim() || "http://localhost:3000/scan";
        const proxyToken = String($("aiProxyToken")?.value || "").trim();
        if (aiSource === "proxy" && !isSafeProxyUrl(proxyUrl)) {
          showToast("Proxy URL must be https:// or http://localhost", 4200);
          return;
        }
        await setConfig({
          geminiEnabled: enabled,
          aiSource,
          aiProxyUrl: proxyUrl,
          aiProxyToken: proxyToken
        });
        await updateSourceUI(aiSource, proxyToken);
        showToast("AI settings saved");
      } catch {
        showToast("Couldn't save the settings");
      }
    });

    $("btnAskAI")?.addEventListener("click", async () => {
      try {
        await askAi();
      } catch (err) {
        showToast(`AI failed: ${String(err?.message || err).slice(0, 120)}`, 4200);
      }
    });

    $("btnCopy")?.addEventListener("click", async () => {
      const entry = await getLatestEntryFromBackground(tabId);
      const report = buildReport(entry);
      const ok = await copyToClipboard(report);
      showToast(ok ? "คัดลอกรายงานแล้ว" : "คัดลอกไม่สำเร็จ");
    });
  }

  document.addEventListener("DOMContentLoaded", init);
})();
