// rules/urlChecks.js
// Pure URL/hostname checks. No DOM access, so they run in the service worker
// and can be unit-tested in Node (see tests/).

// Two-part endings where the real domain has three parts (e.g. bank.co.th)
export const SECOND_LEVEL_SUFFIXES = new Set([
  "co.th", "ac.th", "go.th", "in.th", "or.th", "mi.th", "net.th",
  "co.uk", "org.uk", "ac.uk", "gov.uk",
  "com.au", "net.au", "org.au",
  "com.sg", "co.jp", "co.id", "com.my", "co.kr", "com.br", "com.cn",
  "co.in", "co.nz", "com.hk", "com.tw", "com.vn", "com.ph"
]);

// Brands often impersonated, with ALL domains they legitimately use.
// Matching is done on whole tokens of the hostname (split on "." and "-"),
// never on substrings, so "pineapple.com" is not "apple".
export const KNOWN_BRANDS = {
  google: ["google.com", "google.co.th", "googleapis.com", "googleusercontent.com",
           "gstatic.com", "youtube.com", "gmail.com", "googlemail.com", "withgoogle.com"],
  gmail: ["gmail.com", "google.com"],
  paypal: ["paypal.com", "paypalobjects.com", "paypal.me"],
  microsoft: ["microsoft.com", "microsoftonline.com", "live.com", "office.com",
              "office365.com", "outlook.com", "azure.com", "windows.net", "msn.com", "bing.com"],
  apple: ["apple.com", "icloud.com", "apple.co"],
  icloud: ["icloud.com", "apple.com"],
  facebook: ["facebook.com", "fb.com", "fbcdn.net", "facebook.net", "meta.com"],
  instagram: ["instagram.com", "cdninstagram.com", "facebook.com"],
  amazon: ["amazon.com", "amazon.co.uk", "amazon.co.jp", "amazon.sg", "amazonaws.com", "amazon.in"],
  netflix: ["netflix.com", "nflxext.com", "nflximg.net"],
  agoda: ["agoda.com", "agoda.net"],
  shopee: ["shopee.co.th", "shopee.com", "shopee.sg"],
  lazada: ["lazada.co.th", "lazada.com", "lazada.sg"],
  kasikorn: ["kasikornbank.com", "kasikornbank.co.th"],
  kasikornbank: ["kasikornbank.com"],
  kbank: ["kasikornbank.com"],
  scb: ["scb.co.th", "scbeasy.com"],
  krungthai: ["krungthai.com", "ktb.co.th"],
  bangkokbank: ["bangkokbank.com"],
  krungsri: ["krungsri.com"],
  ttb: ["ttbbank.com"],
  kerryexpress: ["kerryexpress.com"],
  outlook: ["outlook.com", "live.com", "office.com", "microsoft.com"],
  dhl: ["dhl.com", "dhl.co.th"],
  thailandpost: ["thailandpost.co.th"]
};

const ALL_OFFICIAL = new Set(Object.values(KNOWN_BRANDS).flat());

export const URL_SHORTENERS = new Set([
  "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
  "cutt.ly", "rebrand.ly", "shorturl.at", "rb.gy", "t.ly", "s.id", "tiny.cc"
]);

// Cheap/free TLDs heavily abused for phishing (weak signal on its own)
export const RISKY_TLDS = new Set([
  "xyz", "top", "icu", "click", "link", "shop", "buzz", "monster", "rest", "cfd",
  "sbs", "quest", "zip", "mov", "live", "online", "site", "fun", "tk", "ml", "ga", "cf", "gq"
]);

// Free hosting / tunnel / cloud-storage services where anyone can publish a login page.
// Some of these sit under a brand's own domain (storage.googleapis.com, *.blob.core.windows.net,
// *.s3.amazonaws.com, sites.google.com). Being on such a host must NEVER count as "official".
export const FREE_HOSTING = new Set([
  "000webhostapp.com", "weebly.com", "wixsite.com", "firebaseapp.com", "web.app",
  "pages.dev", "workers.dev", "glitch.me", "netlify.app", "vercel.app", "herokuapp.com",
  "github.io", "ngrok.io", "ngrok-free.app", "trycloudflare.com", "repl.co",
  "blogspot.com", "sites.google.com", "godaddysites.com", "webflow.io", "framer.app",
  // Cloud storage / app hosting owned by big brands but open to anyone
  "storage.googleapis.com", "firebasestorage.googleapis.com", "googleusercontent.com",
  "appspot.com", "blob.core.windows.net", "web.core.windows.net", "azurewebsites.net",
  "azureedge.net", "amazonaws.com", "r2.dev", "surge.sh", "onrender.com", "fly.dev"
]);

export function isFreeHosting(hostname) {
  const h = String(hostname || "").toLowerCase();
  for (const d of FREE_HOSTING) {
    if (h === d || h.endsWith("." + d)) return true;
  }
  return false;
}

export function registrableDomain(hostname) {
  const parts = String(hostname || "").toLowerCase().replace(/\.$/, "").split(".").filter(Boolean);
  if (parts.length <= 2) return parts.join(".");
  const lastTwo = parts.slice(-2).join(".");
  if (SECOND_LEVEL_SUFFIXES.has(lastTwo)) return parts.slice(-3).join(".");
  return lastTwo;
}

export function isIpAddress(hostname) {
  const h = String(hostname || "");
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(h) || /^\[?[0-9a-f:]+\]?$/i.test(h) && h.includes(":");
}

export function isPrivateHost(hostname) {
  const h = String(hostname || "").toLowerCase();
  return h === "localhost" || h.endsWith(".local") ||
    /^(10\.|127\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(h);
}

// Undo common character tricks: paypa1 -> paypal, g00gle -> google, rn -> m
export function normalizeHomoglyphs(s) {
  return String(s || "").toLowerCase()
    .replace(/rn/g, "m").replace(/vv/g, "w")
    .replace(/0/g, "o").replace(/1/g, "l").replace(/3/g, "e")
    .replace(/4/g, "a").replace(/5/g, "s").replace(/7/g, "t").replace(/\$/g, "s");
}

export function editDistance(a, b) {
  if (Math.abs(a.length - b.length) > 2) return 99;
  const dp = Array.from({ length: a.length + 1 }, (_, i) => [i]);
  for (let j = 1; j <= b.length; j++) dp[0][j] = j;
  for (let i = 1; i <= a.length; i++) {
    for (let j = 1; j <= b.length; j++) {
      dp[i][j] = Math.min(
        dp[i - 1][j] + 1,
        dp[i][j - 1] + 1,
        dp[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1)
      );
      // transposition (gogole)
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) {
        dp[i][j] = Math.min(dp[i][j], dp[i - 2][j - 2] + 1);
      }
    }
  }
  return dp[a.length][b.length];
}

export function isOfficialDomain(hostname) {
  return ALL_OFFICIAL.has(registrableDomain(hostname));
}

/**
 * Returns { brand, kind } where kind is:
 *  - "brand-in-host": brand appears as a whole token (paypal.secure-login.com, paypal-verify.net)
 *  - "typosquat":     the domain's main label is a near-miss of a brand (paypa1.com, gooogle.com)
 * or null if nothing matches / the domain is the brand's official one.
 */
export function findBrandImpersonation(hostname) {
  const host = String(hostname || "").toLowerCase();
  const real = registrableDomain(host);
  if (!real || ALL_OFFICIAL.has(real)) return null;

  const tokens = host.split(/[.-]/).filter(Boolean);
  const normTokens = tokens.map(normalizeHomoglyphs);
  const mainLabel = real.split(".")[0];
  const normMain = normalizeHomoglyphs(mainLabel);
  // Brand names split by hyphens: net-fix-billing.com (netfix ~ netflix), pay-pal-login.com.
  // Join 2-3 neighbouring parts of the main label and compare those too.
  const parts = mainLabel.split("-").filter(Boolean);
  const joined = [];
  for (let i = 0; i < parts.length; i++) {
    for (let n = 2; n <= 3 && i + n <= parts.length; n++) {
      joined.push(normalizeHomoglyphs(parts.slice(i, i + n).join("")));
    }
  }

  for (const [brand, official] of Object.entries(KNOWN_BRANDS)) {
    if (official.includes(real)) continue;

    // Short brands (scb, ttb, dhl, line) only as an exact token, to avoid noise
    if (tokens.includes(brand)) return { brand, kind: "brand-in-host" };
    if (brand.length >= 5 && normTokens.includes(brand)) return { brand, kind: "typosquat" };

    // Brand glued to other words in the main label: paypalsecure.com, securepaypal.com
    // (6+ letters, at the start or end only, so "pineapple" is not "apple")
    if (brand.length >= 6 && normMain !== brand &&
        (normMain.startsWith(brand) || normMain.endsWith(brand))) {
      return { brand, kind: "brand-in-host" };
    }

    // Near-miss spelling of the main label: gooogle, paypai, amazom
    // (6+ letters only: "apply"/"apple" are one edit apart and both real words)
    const maxEdits = brand.length >= 8 ? 2 : 1;
    if (brand.length >= 6) {
      const d = editDistance(normMain, brand);
      if (d > 0 && d <= maxEdits) return { brand, kind: "typosquat" };
    }

    // Hyphen-split brand: exact (pay-pal) or a near miss (net-fix), same length rules as above
    if (brand.length >= 5 && joined.includes(brand)) return { brand, kind: "brand-in-host" };
    if (brand.length >= 6 && joined.some(j => { const d = editDistance(j, brand); return d > 0 && d <= maxEdits; })) {
      return { brand, kind: "typosquat" };
    }
  }
  return null;
}

export function analyzeUrl(rawUrl) {
  let u;
  try {
    u = new URL(rawUrl);
  } catch {
    return null;
  }
  const hostname = u.hostname.toLowerCase();
  const real = registrableDomain(hostname);
  const tld = hostname.split(".").pop();
  const imp = findBrandImpersonation(hostname);
  const onFreeHosting = isFreeHosting(hostname);

  return {
    hostname,
    realDomain: real,
    protocol: u.protocol,
    isIpAddress: isIpAddress(hostname),
    isPrivateHost: isPrivateHost(hostname),
    // Official = a brand's own domain AND not a host where anyone can upload pages
    isOfficialBrandDomain: ALL_OFFICIAL.has(real) && !onFreeHosting,
    lookalikeBrand: imp?.brand || null,
    lookalikeKind: imp?.kind || null,
    brandWithHyphen: !!imp && /-/.test(hostname),
    isPunycode: hostname.split(".").some(p => p.startsWith("xn--")),
    tooManySubdomains: hostname.split(".").length >= 5,
    longHostname: hostname.length > 45,
    // "@" in the authority part hides the real destination (http://paypal.com@evil.com)
    hasAtSymbol: !!(u.username || u.password),
    onShortener: URL_SHORTENERS.has(hostname),
    riskyTld: RISKY_TLDS.has(tld),
    onFreeHosting
  };
}
