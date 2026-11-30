// rules/phishingRules.js

export function assessPhishingRisk(signals = {}) {
  let score = 0;
  const reasons = [];

  // ===== Page-level checks =====
  if (signals.page?.protocol === "http:") {
    score += 2;
    reasons.push("Page is not using HTTPS");
  }

  // ===== URL checks =====
  const url = signals.url || {};

  if (url.isIpAddress) {
    score += 3;
    reasons.push("Site uses an IP address instead of a domain name");
  }

  if (url.lookalikeBrand) {
    score += 3;
    reasons.push(
      `Looks like "${url.lookalikeBrand}" but the real domain is ${url.realDomain}` +
      (url.brandWithHyphen ? " (brand name with hyphens)" : "")
    );
  }

  if (url.isPunycode) {
    score += 2;
    reasons.push("Domain uses look-alike characters (punycode)");
  }

  if (url.hasAtSymbol) {
    score += 2;
    reasons.push("URL contains '@', which can hide the real destination");
  }

  if (url.tooManySubdomains) {
    score += 1;
    reasons.push("Unusually long domain with many subdomains");
  }

  if (url.onShortener) {
    score += 1;
    reasons.push("Page is on a URL shortener, so the real destination is hidden");
  }

  if (url.shortenedLinks > 0) {
    score += 1;
    reasons.push("Page contains shortened links that hide their destination");
  }

  if (url.mismatchedLinks > 0) {
    score += 2;
    reasons.push("Link text shows one domain but the link goes to another");
  }

  // ===== Form / input checks =====
  const fields = signals.fields || {};

  if (fields.hasPasswordField) {
    score += 2;
    reasons.push("Password input field detected");
  }

  if (fields.hasSensitiveInputs) {
    score += 2;
    reasons.push("Sensitive input fields detected (email, credit card, etc.)");
  }

  if (fields.formActionExternal) {
    score += 3;
    reasons.push("Login form submits to external domain");
  }

  // ===== Keyword / content checks =====
  const keywords = signals.keywords || {};

  if (keywords.urgentLanguage) {
    score += 1;
    reasons.push("Urgent or fear-based language detected");
  }

  if (keywords.accountThreats) {
    score += 2;
    reasons.push("Threats about account suspension or compromise");
  }

  if (keywords.downloadExecutable) {
    score += 3;
    reasons.push("Executable download language detected (possible malware)");
  }

  // ===== Final risk level =====
  let level = "low";
  if (score >= 6) level = "high";
  else if (score >= 3) level = "medium";

  return {
    level,
    score,
    reasons
  };
}
