// content.js
// Collects page signals (no HTML, no field values, no PII) and warns the user
// before they submit credentials on a page the background rated HIGH risk.
// URL/hostname checks live in rules/urlChecks.js and run in the background.

(function () {
  if (window.__notifyPtLoaded) {
    // Re-injected by the popup's Rescan: just send fresh signals.
    window.__notifyPtRescan?.();
    return;
  }
  window.__notifyPtLoaded = true;

  const SECOND_LEVEL_SUFFIXES = new Set([
    "co.th", "ac.th", "go.th", "in.th", "or.th", "mi.th", "net.th",
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au",
    "com.sg", "co.jp", "co.id", "com.my", "co.kr", "com.br", "com.cn",
    "co.in", "co.nz", "com.hk", "com.tw", "com.vn", "com.ph"
  ]);
  const URL_SHORTENERS = new Set([
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "cutt.ly", "rebrand.ly", "shorturl.at", "rb.gy", "t.ly", "s.id", "tiny.cc"
  ]);
  // Real executables only. Archives (.zip/.rar) are too common on legit sites.
  const EXECUTABLE_EXT = /\.(exe|msi|scr|bat|cmd|ps1|vbs|jar|apk|dmg|pkg|hta|lnk|iso)$/i;
  // File names that look like domains in link text ("report.pdf", "Node.js")
  const FILE_LIKE_TLD = /\.(pdf|docx?|xlsx?|pptx?|txt|csv|zip|rar|png|jpe?g|gif|svg|mp[34]|html?|php|aspx?|js|ts|css|json|md|py|exe|apk)$/i;

  let lastAssessment = null;
  let userConfirmedSubmit = false;

  function registrableDomain(hostname) {
    const parts = String(hostname || "").toLowerCase().split(".").filter(Boolean);
    if (parts.length <= 2) return parts.join(".");
    const lastTwo = parts.slice(-2).join(".");
    return SECOND_LEVEL_SUFFIXES.has(lastTwo) ? parts.slice(-3).join(".") : lastTwo;
  }

  function textSample() {
    try {
      // Larger than before (800 chars missed most of the page), still capped.
      return (document.body?.innerText || "").slice(0, 5000).toLowerCase();
    } catch {
      return "";
    }
  }

  function isVisible(el) {
    try {
      if (el.type === "hidden") return false;
      const r = el.getBoundingClientRect();
      const st = getComputedStyle(el);
      return r.width > 0 && r.height > 0 && st.visibility !== "hidden" && st.display !== "none";
    } catch {
      return true;
    }
  }

  // Real password boxes, plus text boxes disguised as one (CSS-masked or marked
  // with a password autocomplete), which phishing kits use to dodge detection.
  function isPasswordInput(i) {
    if (!(i instanceof HTMLInputElement)) return false;
    if (i.type === "password") return true;
    if (i.type !== "text" && i.type !== "tel") return false;
    const ac = (i.autocomplete || "").toLowerCase();
    if (ac === "current-password" || ac === "new-password") return true;
    try {
      const mask = getComputedStyle(i).getPropertyValue("-webkit-text-security");
      return !!mask && mask !== "none";
    } catch {
      return false;
    }
  }

  function isSecretInput(el) {
    return el instanceof HTMLInputElement && (isPasswordInput(el) || isCardInput(el) || isOtpInput(el));
  }

  function isCardInput(i) {
    const ac = (i.autocomplete || "").toLowerCase();
    if (ac.startsWith("cc-")) return ac === "cc-number" || ac === "cc-csc";
    const id = `${i.name || ""} ${i.id || ""} ${i.placeholder || ""}`.toLowerCase();
    return /card.?num|cc.?num|credit.?card|cvv|cvc|เลขบัตร/.test(id);
  }

  function isOtpInput(i) {
    const ac = (i.autocomplete || "").toLowerCase();
    if (ac === "one-time-code") return true;
    const id = `${i.name || ""} ${i.id || ""} ${i.placeholder || ""}`.toLowerCase();
    return /\botp\b|one.?time|verification.?code|รหัส\s*otp/.test(id);
  }

  // ===== Inputs hidden in Shadow DOM (web components) =====
  // document.querySelectorAll() does not look inside shadow roots, so a phishing kit
  // could hide its login form there. chrome.dom.openOrClosedShadowRoot() lets the
  // extension see open AND closed roots.
  const MAX_ELEMENTS = 30000;
  const hookedRoots = new WeakSet();

  function shadowRootOf(el) {
    try {
      return chrome.dom?.openOrClosedShadowRoot?.(el) || el.shadowRoot || null;
    } catch {
      return null;
    }
  }

  function collectDeep() {
    const inputs = [];
    const forms = [];
    let seen = 0;
    const walk = (root, depth) => {
      for (const el of root.querySelectorAll("*")) {
        if (++seen > MAX_ELEMENTS) return;
        if (el instanceof HTMLInputElement) inputs.push(el);
        else if (el instanceof HTMLFormElement) forms.push(el);
        const sr = depth < 6 ? shadowRootOf(el) : null;
        if (sr) {
          hookShadowRoot(sr);
          walk(sr, depth + 1);
        }
      }
    };
    walk(document, 0);
    return { inputs, forms };
  }

  // The element that really has focus, looking through shadow roots
  // (focus events from inside a shadow root report the host element instead).
  function deepActive() {
    let el = document.activeElement;
    for (let i = 0; i < 10 && el; i++) {
      const sr = shadowRootOf(el);
      if (!sr?.activeElement) break;
      el = sr.activeElement;
    }
    return el;
  }

  function collectFieldSignals() {
    const deep = collectDeep();
    const inputs = deep.inputs.filter(isVisible);
    const pw = inputs.filter(isPasswordInput);
    const card = inputs.filter(isCardInput);
    const otp = inputs.filter(isOtpInput);
    const email = inputs.filter(i => i.type === "email" || /email/i.test(i.name || i.id || ""));

    // Only forms that actually collect secrets matter for "where does it submit"
    const secretInputs = new Set([...pw, ...card, ...otp]);
    const pageDomain = registrableDomain(location.hostname);
    let formActionExternal = false;
    let formActionInsecure = false;
    let formActionDomain = "";

    for (const f of deep.forms) {
      if (![...f.elements].some(el => secretInputs.has(el))) continue;
      const action = (f.getAttribute("action") || "").trim();
      if (!action) continue;
      if (/^(mailto|data|javascript):/i.test(action)) {
        formActionInsecure = true;
        continue;
      }
      try {
        const target = new URL(action, location.href);
        const d = registrableDomain(target.hostname);
        // Compare real domains: login.example.com -> auth.example.com is fine
        if (d && d !== pageDomain) {
          formActionExternal = true;
          formActionDomain = d;
        }
      } catch {
        // ignore unparsable action
      }
    }

    return {
      hasPasswordField: pw.length > 0,
      hasCardField: card.length > 0,
      hasOtpField: otp.length > 0,
      hasSensitiveInputs: email.length + card.length > 0,
      passwordInputs: pw.length,
      emailInputs: email.length,
      creditCardLikeInputs: card.length,
      formActionExternal,
      formActionInsecure,
      formActionDomain
    };
  }

  function collectLinkSignals() {
    let links = [];
    try {
      links = Array.from(document.querySelectorAll("a[href]")).slice(0, 2000);
    } catch {
      return { shortenedLinks: 0, mismatchedLinks: 0, executableLinks: 0 };
    }

    let shortenedLinks = 0;
    let mismatchedLinks = 0;
    let executableLinks = 0;

    for (const a of links) {
      let target;
      try {
        target = new URL(a.href, location.href);
      } catch {
        continue;
      }
      if (!/^https?:$/.test(target.protocol)) continue;

      if (URL_SHORTENERS.has(target.hostname.toLowerCase())) shortenedLinks++;
      if (EXECUTABLE_EXT.test(target.pathname)) executableLinks++;

      // Only when the WHOLE link text is a domain/URL, e.g. "www.paypal.com"
      // (not "Read our guide at example.com" or "report.pdf")
      const text = (a.textContent || "").trim().toLowerCase();
      if (text.length > 80 || FILE_LIKE_TLD.test(text)) continue;
      const m = text.match(/^(?:https?:\/\/)?((?:[a-z0-9-]+\.)+[a-z]{2,})(?:[/?#].*)?$/);
      if (!m) continue;
      if (registrableDomain(m[1]) !== registrableDomain(target.hostname)) mismatchedLinks++;
    }
    return { shortenedLinks, mismatchedLinks, executableLinks };
  }

  function has(text, list) {
    return list.some(k => text.includes(k));
  }

  function collectKeywordSignals() {
    const text = textSample();
    // Removed generic words ("download", "install", "ความปลอดภัย" = "security")
    // that matched almost every legitimate page.
    const urgent = ["act now", "immediately", "within 24 hours", "within 48 hours",
      "final notice", "last warning", "ด่วนที่สุด", "ภายใน 24 ชั่วโมง", "ทันที"];
    const threats = ["account will be suspended", "account has been suspended", "account locked",
      "account has been locked", "unusual activity", "suspicious login", "verify your identity",
      "confirm your account", "update your payment", "บัญชีจะถูกระงับ", "บัญชีถูกระงับ",
      "บัญชีถูกล็อก", "ตรวจพบการเข้าสู่ระบบผิดปกติ", "ยืนยันตัวตน"];
    const urgentHit = has(text, urgent);
    const threatHit = has(text, threats);
    return {
      urgentLanguage: urgentHit,
      accountThreats: threatHit,
      totalKeywordHits: urgent.filter(k => text.includes(k)).length + threats.filter(k => text.includes(k)).length
    };
  }

  // content.js runs in every frame (manifest: all_frames), because phishing kits can put
  // the login form in an iframe. Frames only report their input fields; the background
  // merges them into the tab's result and scores them with the TOP page's address.
  const IS_TOP = window === window.top;

  function collectSignals() {
    if (!IS_TOP) return { fields: collectFieldSignals() };
    return {
      page: {
        hostname: location.hostname,
        protocol: location.protocol,
        title: (document.title || "").slice(0, 150)
      },
      fields: collectFieldSignals(),
      links: collectLinkSignals(),
      keywords: collectKeywordSignals()
    };
  }

  let lastSentKey = "";
  let frameReportedSecrets = false;
  function sendSignals(force = false) {
    if (!extensionAlive()) return stopWatching();
    try {
      const signals = collectSignals();
      if (!IS_TOP) {
        // Ads and embeds are mostly input-free: only report frames that collect secrets
        // (or that did before, so the background can clear them).
        const f = signals.fields;
        const hasSecrets = f.hasPasswordField || f.hasCardField || f.hasOtpField;
        if (!hasSecrets && !frameReportedSecrets) return;
        frameReportedSecrets = hasSecrets;
      }
      // Avoid re-scoring identical pages on every DOM mutation
      const key = JSON.stringify(signals);
      if (!force && key === lastSentKey) return;
      lastSentKey = key;
      chrome.runtime.sendMessage({ type: "phishing_signals", signals }, (res) => {
        if (chrome.runtime.lastError) return;
        if (res?.assessment) {
          lastAssessment = res;
          // If the user is already typing in a secret field when the HIGH result
          // arrives (e.g. a login form revealed late), warn now.
          const active = deepActive();
          if (isHighRisk() && isSecretInput(active)) warnOnField(active);
        }
      });
    } catch (err) {
      if (!extensionAlive()) return stopWatching(); // extension reloaded: not an error
      console.warn("Security content script error:", err);
    }
  }
  window.__notifyPtRescan = () => sendSignals(true);

  // After the extension is reloaded or updated, scripts already running in open
  // tabs are cut off from it ("Extension context invalidated"). Chrome clears
  // chrome.runtime.id then; stop quietly. Refreshing the tab loads the new version.
  function extensionAlive() {
    try { return !!chrome.runtime?.id; } catch { return false; }
  }
  let pageObserver = null;
  function stopWatching() {
    pageObserver?.disconnect();
    pageObserver = null;
  }

  // ===== Pre-submit warning (the feature described in the README) =====
  function formAsksForSecrets(form) {
    return [...(form?.elements || [])].some(isSecretInput);
  }

  function isHighRisk() {
    return !userConfirmedSubmit && lastAssessment?.assessment?.level === "high" && !lastAssessment?.suppressed;
  }

  function warningText() {
    const reasons = (lastAssessment?.assessment?.reasons || []).slice(0, 4).map(r => "• " + r).join("\n");
    return (
      "⚠️ Notify-PT: this page looks like PHISHING.\n\n" + reasons +
      "\n\nDo NOT enter your password, OTP or card details unless you are sure this is the real site.\n\n" +
      "Press OK to submit anyway, or Cancel to stay safe."
    );
  }

  let warningOpen = false;
  function warnOnField(el) {
    if (warningOpen || !isHighRisk()) return;
    warningOpen = true;
    try {
      if (window.confirm(warningText())) userConfirmedSubmit = true;
      else el?.blur?.();
    } finally {
      warningOpen = false;
    }
  }

  // Registered immediately at document_start on `window` in the capture phase, i.e.
  // before any page script can add its own listener. Listeners on the same target run
  // in registration order, so a phishing page cannot stopImmediatePropagation() ours.
  function onSubmit(e) {
    if (!isHighRisk() || !formAsksForSecrets(e.target)) return;
    if (!window.confirm(warningText())) {
      e.preventDefault();
      e.stopImmediatePropagation();
    } else {
      userConfirmedSubmit = true;
    }
  }
  window.addEventListener("submit", onSubmit, true);

  // "submit" does not cross shadow-root boundaries, so listen on each shadow root
  // we find too, and watch it for login forms added later.
  function hookShadowRoot(sr) {
    if (hookedRoots.has(sr)) return;
    hookedRoots.add(sr);
    sr.addEventListener("submit", onSubmit, true);
    observeRoot?.(sr);
  }

  // Many phishing kits send credentials with fetch() instead of a form submit,
  // so also warn when the user focuses a password / card / OTP field.
  window.addEventListener("focusin", () => {
    const el = deepActive();
    if (!isSecretInput(el)) return;
    if (isHighRisk()) {
      warnOnField(el);
    } else if (!userConfirmedSubmit) {
      // The field may have just become visible (multi-step login): rescan now.
      // If the result is HIGH, sendSignals' callback warns while the field is focused.
      sendSignals(true);
    }
  }, true);

  // ===== Scan schedule =====
  // document_start is too early (no body yet), so scan after DOM ready / load,
  // then watch for login forms that single-page apps inject later.
  function addsInputs(mutations) {
    for (const m of mutations) {
      for (const n of m.addedNodes) {
        if (n.nodeType !== 1) continue;
        if (n.tagName === "INPUT" || n.tagName === "FORM" || n.querySelector?.("input, form")) return true;
      }
    }
    return false;
  }

  let observeRoot = null;
  function startObserver() {
    const startedAt = Date.now();
    let t = null;
    const obs = pageObserver = new MutationObserver((mutations) => {
      // Top page, first minute: rescan on any change (page still loading / rendering).
      // After that (and always in frames): only rescan when new inputs or forms appear,
      // so login forms revealed late are still caught without slowing busy pages.
      const lightweight = !IS_TOP || Date.now() - startedAt > 60000;
      if (lightweight && !addsInputs(mutations)) return;
      clearTimeout(t);
      t = setTimeout(() => sendSignals(), 800);
    });
    // Mutations inside shadow roots aren't reported to the document's observer,
    // so each discovered shadow root gets observed too.
    observeRoot = (root) => obs.observe(root, { childList: true, subtree: true });
    observeRoot(document.documentElement);
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", () => {
      setTimeout(() => sendSignals(true), 250);
      startObserver();
    }, { once: true });
  } else {
    startObserver(); // first, so shadow roots found by the scan get observed
    sendSignals(true);
  }
  window.addEventListener("load", () => setTimeout(() => sendSignals(), 500), { once: true });

  chrome.runtime.onMessage.addListener((msg) => {
    if (msg?.type === "REQUEST_PHISHING_SIGNALS") sendSignals(true);
  });
})();
