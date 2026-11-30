// content.js
// Blue Team content script: extract minimal security signals only (NO HTML, NO PII)

(function () {
  function safeLowerTextSample() {
    try {
      return (document.body?.innerText || "").slice(0, 800).toLowerCase();
    } catch {
      return "";
    }
  }

  function countInputsByType(type) {
    try {
      return document.querySelectorAll(`input[type="${type}"]`).length;
    } catch {
      return 0;
    }
  }

  function countCreditCardLikeInputs() {
    try {
      const inputs = Array.from(document.querySelectorAll("input"));
      return inputs.filter(i => {
        const ac = (i.autocomplete || "").toLowerCase();
        return ["cc-number", "cardnumber", "credit-card"].includes(ac);
      }).length;
    } catch {
      return 0;
    }
  }

  function hasExternalFormAction() {
    try {
      const forms = Array.from(document.querySelectorAll("form"));
      const pageHost = location.hostname;
      return forms.some(f => {
        const action = f.getAttribute("action") || "";
        if (!action) return false;
        let u;
        try {
          u = new URL(action, location.href);
        } catch {
          return false;
        }
        return !!u.hostname && u.hostname !== pageHost;
      });
    } catch {
      return false;
    }
  }

  function countSuspiciousDownloadLinks() {
    try {
      const links = Array.from(document.querySelectorAll("a"));
      return links
        .map(a => a.getAttribute("href") || "")
        .filter(href => /\.(exe|msi|bat|scr|ps1|jar|apk|zip|rar)$/i.test(href))
        .length;
    } catch {
      return 0;
    }
  }

  // ===== URL checks =====
  // Two-part endings where the real domain has three parts (e.g. bank.co.th)
  const SECOND_LEVEL_SUFFIXES = [
    "co.th", "ac.th", "go.th", "in.th", "or.th",
    "co.uk", "org.uk", "ac.uk",
    "com.au", "com.sg", "co.jp", "co.id", "com.my"
  ];

  // Brands often impersonated, with their real domains
  const KNOWN_BRANDS = {
    google: ["google.com", "google.co.th"],
    paypal: ["paypal.com"],
    microsoft: ["microsoft.com", "live.com", "office.com"],
    apple: ["apple.com", "icloud.com"],
    facebook: ["facebook.com"],
    amazon: ["amazon.com"],
    netflix: ["netflix.com"],
    agoda: ["agoda.com"],
    kasikorn: ["kasikornbank.com"],
    kbank: ["kasikornbank.com"],
    scb: ["scb.co.th"],
    krungthai: ["krungthai.com"]
  };

  const URL_SHORTENERS = [
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
    "is.gd", "buff.ly", "cutt.ly", "rebrand.ly", "shorturl.at"
  ];

  // The real ("registrable") domain is at the END of the hostname:
  // google.com.cust-login.ie -> cust-login.ie
  function registrableDomain(hostname) {
    const parts = String(hostname || "").toLowerCase().split(".").filter(Boolean);
    if (parts.length <= 2) return parts.join(".");
    const lastTwo = parts.slice(-2).join(".");
    if (SECOND_LEVEL_SUFFIXES.includes(lastTwo)) return parts.slice(-3).join(".");
    return lastTwo;
  }

  function isIpAddress(hostname) {
    return /^\d{1,3}(\.\d{1,3}){3}$/.test(hostname) || hostname.includes(":");
  }

  // A brand name appears in the hostname, but the real domain is not that brand's
  function findLookalikeBrand(hostname) {
    const host = String(hostname || "").toLowerCase();
    const realDomain = registrableDomain(host);
    for (const [brand, officialDomains] of Object.entries(KNOWN_BRANDS)) {
      if (!host.includes(brand)) continue;
      if (officialDomains.includes(realDomain)) continue;
      return brand;
    }
    return null;
  }

  // Visible link text looks like a domain, but the link goes somewhere else
  function countMismatchedLinks(links) {
    let count = 0;
    for (const a of links) {
      const text = (a.textContent || "").trim().toLowerCase();
      const shown = text.match(/([a-z0-9-]+\.)+[a-z]{2,}/);
      if (!shown) continue;
      let target;
      try {
        target = new URL(a.href, location.href).hostname;
      } catch {
        continue;
      }
      if (!target) continue;
      if (registrableDomain(shown[0]) !== registrableDomain(target)) count++;
    }
    return count;
  }

  function collectUrlSignals() {
    const hostname = (location.hostname || "").toLowerCase();
    const fullUrl = location.href || "";

    let links = [];
    try {
      links = Array.from(document.querySelectorAll("a[href]"));
    } catch {
      links = [];
    }

    const shortenedLinks = links.filter(a => {
      try {
        const h = new URL(a.href, location.href).hostname.toLowerCase();
        return URL_SHORTENERS.includes(h);
      } catch {
        return false;
      }
    }).length;

    const lookalikeBrand = findLookalikeBrand(hostname);

    return {
      hostname,
      realDomain: registrableDomain(hostname),
      isIpAddress: isIpAddress(hostname),
      lookalikeBrand,
      // Hyphens next to a brand name (e.g. google-search.com)
      brandWithHyphen: !!lookalikeBrand && hostname.includes("-"),
      // "xn--" = punycode, often used for look-alike characters
      isPunycode: hostname.split(".").some(p => p.startsWith("xn--")),
      tooManySubdomains: hostname.split(".").length >= 5,
      // An "@" before the host hides the real destination
      hasAtSymbol: /^[a-z]+:\/\/[^/]*@/i.test(fullUrl),
      onShortener: URL_SHORTENERS.includes(hostname),
      shortenedLinks,
      mismatchedLinks: countMismatchedLinks(links)
    };
  }

  function keywordStats(textSample, list) {
    const hits = [];
    for (const k of list) {
      if (textSample.includes(k)) hits.push(k);
    }
    return { total: hits.length, unique: hits.length };
  }

  function collectSignals() {
    const hostname = location.hostname;
    const protocol = location.protocol;
    const text = safeLowerTextSample();

    const urgentKeywords = [
      "urgent",
      "immediately",
      "act now",
      "within 24 hours",
      "ด่วน",
      "เร่งด่วน",
      "ทันที",
      "ภายใน 24 ชั่วโมง"
    ];
    const threatKeywords = [
      "account will be suspended",
      "account locked",
      "security alert",
      "suspicious login",
      "บัญชีจะถูกระงับ",
      "บัญชีถูกล็อก",
      "ความปลอดภัย",
      "ตรวจพบการเข้าสู่ระบบผิดปกติ"
    ];
    const downloadKeywords = [
      "download",
      "install",
      "update required",
      "ดาวน์โหลด",
      "ติดตั้ง",
      "ต้องอัปเดต"
    ];

    const urgent = keywordStats(text, urgentKeywords);
    const threat = keywordStats(text, threatKeywords);
    const down = keywordStats(text, downloadKeywords);

    const passwordInputs = countInputsByType("password");
    const emailInputs = countInputsByType("email");
    const phoneInputs = countInputsByType("tel");
    const creditCardLikeInputs = countCreditCardLikeInputs();

    const hasPasswordField = passwordInputs > 0;
    const hasSensitiveInputs = (emailInputs + phoneInputs + creditCardLikeInputs) > 0;
    const formActionExternal = hasExternalFormAction();

    const suspiciousDownloadLinks = countSuspiciousDownloadLinks();
    const url = collectUrlSignals();

    return {
      page: { hostname, protocol },
      url,
      fields: {
        hasPasswordField,
        hasSensitiveInputs,
        formActionExternal,
        passwordInputs,
        emailInputs,
        creditCardLikeInputs
      },
      keywords: {
        urgentLanguage: urgent.total > 0,
        accountThreats: threat.total > 0,
        downloadExecutable: down.total > 0 || suspiciousDownloadLinks > 0,
        totalKeywordHits: urgent.total + threat.total + down.total,
        uniqueKeywordsHit: urgent.unique + threat.unique + down.unique
      },
      downloads: {
        suspiciousDownloadLinks
      }
    };
  }

  function sendSignals() {
    try {
      const signals = collectSignals();
      chrome.runtime.sendMessage({ type: "phishing_signals", signals });
    } catch (err) {
      // Fail silently – never break the page
      console.warn("Security content script error:", err);
    }
  }

  // Initial + post-load refresh (text and forms are often not ready at document_start)
  sendSignals();
  document.addEventListener("DOMContentLoaded", () => setTimeout(sendSignals, 250), { once: true });
  window.addEventListener("load", () => setTimeout(sendSignals, 250), { once: true });

  chrome.runtime.onMessage.addListener((msg) => {
    if (msg?.type !== "REQUEST_PHISHING_SIGNALS") return;
    sendSignals();
  });
})();
