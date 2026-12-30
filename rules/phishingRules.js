// rules/phishingRules.js
//
// Scoring idea: a phishing page = (a reason to distrust the site) + (it asks for secrets).
// Neither half alone is enough: every real bank has a password field, and plenty of
// harmless sites are on cheap TLDs. So credential fields only add risk when combined
// with a URL/page red flag, which removes most false alarms on legitimate login pages.

import { KNOWN_BRANDS, registrableDomain } from "./urlChecks.js";

export const THRESHOLDS = { medium: 3, high: 7 };

export function assessPhishingRisk(signals = {}) {
  let score = 0;
  const reasons = [];
  const add = (pts, reason) => {
    score += pts;
    reasons.push(reason);
  };

  const url = signals.url || {};
  const fields = signals.fields || {};
  const page = signals.page || {};
  const keywords = signals.keywords || {};
  const links = signals.links || {};

  const trusted = !!url.isOfficialBrandDomain;
  const local = !!url.isPrivateHost;
  const asksForSecrets = !!(fields.hasPasswordField || fields.hasCardField || fields.hasOtpField);

  // ===== 1. URL red flags (independent of page content) =====
  let urlRisk = 0;
  const addUrl = (pts, reason) => {
    urlRisk += pts;
    add(pts, reason);
  };

  if (url.lookalikeKind === "typosquat") {
    addUrl(4, `Domain "${url.realDomain}" is a misspelling of "${url.lookalikeBrand}"`);
  } else if (url.lookalikeKind === "brand-in-host") {
    addUrl(4, `Uses the name "${url.lookalikeBrand}" but the real domain is ${url.realDomain}`);
  }
  if (url.isIpAddress && !local) addUrl(3, "Site uses an IP address instead of a domain name");
  if (url.hasAtSymbol) addUrl(4, "URL contains '@', which hides the real destination");
  if (url.isPunycode) addUrl(2, "Domain uses look-alike characters (punycode)");
  if (url.onFreeHosting) addUrl(1, "Hosted on a free hosting service anyone can publish to");
  if (url.riskyTld) addUrl(1, "Domain uses a TLD commonly abused for phishing");
  if (url.tooManySubdomains || url.longHostname) addUrl(1, "Unusually long domain with many subdomains");
  if (url.onShortener) addUrl(1, "Page is on a URL shortener, so the real destination is hidden");

  // ===== 2. Page pretends to be a brand it is not hosted on =====
  // e.g. <title>Sign in – Microsoft</title> on some-site.web.app
  // On public hosting, a brand's own storage domain (x.blob.core.windows.net) still counts
  // as impersonation: Microsoft does not host its login page in a customer's storage bucket.
  const realDomain = url.realDomain || registrableDomain(page.hostname);
  const impersonatedInTitle = (page.titleBrands || []).find(
    b => KNOWN_BRANDS[b] && (url.onFreeHosting || !KNOWN_BRANDS[b].includes(realDomain))
  );
  if (impersonatedInTitle && !trusted && asksForSecrets) {
    const where = url.onFreeHosting
      ? `${url.hostname || page.hostname} (public hosting anyone can upload to)`
      : realDomain;
    add(4, `Page title claims to be "${impersonatedInTitle}" but the site is ${where}`);
    urlRisk += 1;
  }

  // ===== 3. Credential collection, weighted by context =====
  if (asksForSecrets && !trusted) {
    const what = fields.hasCardField ? "card details" : fields.hasOtpField && !fields.hasPasswordField ? "an OTP code" : "a password";

    if (page.protocol === "http:" && !local) {
      add(3, `Asks for ${what} over an unencrypted (HTTP) connection`);
    }
    if (fields.formActionInsecure) {
      add(3, "Login form sends data to a non-web address (mailto:/data:/javascript:)");
    } else if (fields.formActionExternal) {
      add(2, `Login form sends data to another site (${fields.formActionDomain || "external domain"})`);
    }
    if (urlRisk >= 3) {
      add(3, `Asks for ${what} on a site that shows strong red flags`);
    } else if (urlRisk > 0) {
      add(2, `Asks for ${what} on a site that already shows red flags`);
    }
  } else if (page.protocol === "http:" && !local && !trusted) {
    add(1, "Page is not using HTTPS");
  }

  // ===== 4. Supporting signals (only count once something else is off) =====
  // Words like "urgent" or "security" appear on countless legitimate pages,
  // so on their own they are not worth an alert.
  const suspicious = score > 0;
  if (suspicious && !trusted) {
    if (keywords.accountThreats) add(2, "Threatens account suspension or compromise");
    else if (keywords.urgentLanguage) add(1, "Urgent or fear-based language");
    if (links.mismatchedLinks > 0) add(1, "Link text shows one domain but the link goes to another");
    if (links.shortenedLinks > 0) add(1, "Page contains shortened links that hide their destination");
  }

  if (links.executableLinks > 0 && !trusted) {
    add(suspicious ? 3 : 1, "Links to executable files (possible malware)");
  }

  let level = "low";
  if (score >= THRESHOLDS.high) level = "high";
  else if (score >= THRESHOLDS.medium) level = "medium";

  return { level, score, reasons };
}
