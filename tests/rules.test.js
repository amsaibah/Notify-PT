// Run with: node --test tests/
// Labeled scenarios: add a case here whenever you find a false alarm or a miss.
import { test } from "node:test";
import assert from "node:assert/strict";
import { analyzeUrl, findBrandImpersonation } from "../rules/urlChecks.js";
import { assessPhishingRisk } from "../rules/phishingRules.js";
import { KNOWN_BRANDS } from "../rules/urlChecks.js";

const LOGIN = { hasPasswordField: true, hasSensitiveInputs: true, passwordInputs: 1, emailInputs: 1 };
const CARD = { hasCardField: true, hasSensitiveInputs: true };

function brandsInTitle(title) {
  const t = String(title || "").toLowerCase();
  return Object.keys(KNOWN_BRANDS).filter(b => new RegExp(`(^|[^a-z])${b}([^a-z]|$)`).test(t));
}

function scan(href, { fields = {}, title = "", keywords = {}, links = {} } = {}) {
  const url = analyzeUrl(href);
  return assessPhishingRisk({
    url,
    page: { hostname: url.hostname, protocol: url.protocol, titleBrands: brandsInTitle(title) },
    fields,
    keywords,
    links
  });
}

// [description, url, page, expected level]
const CASES = [
  // ---- Legitimate sites: must NOT be high (ideally low) ----
  ["Google sign-in", "https://accounts.google.com/signin", { fields: LOGIN, title: "Sign in - Google Accounts" }, "low"],
  ["Microsoft 365 sign-in", "https://login.microsoftonline.com/common/oauth2", { fields: LOGIN, title: "Sign in to your account" }, "low"],
  ["PayPal login", "https://www.paypal.com/signin", { fields: LOGIN, title: "Log in to your PayPal account" }, "low"],
  ["SCB Easy", "https://www.scbeasy.com/online/easynet", { fields: LOGIN, title: "SCB Easy Net" }, "low"],
  ["K PLUS bank", "https://www.kasikornbank.com/th/personal", { fields: LOGIN, keywords: { accountThreats: true } }, "low"],
  ["GitHub login", "https://github.com/login", { fields: LOGIN, title: "Sign in to GitHub" }, "low"],
  ["Shop checkout", "https://www.lazada.co.th/checkout", { fields: CARD }, "low"],
  ["News article with 'urgent'", "https://www.bbc.com/news/world", { keywords: { urgentLanguage: true } }, "low"],
  ["Software site with downloads", "https://www.videolan.org/vlc/", { links: { executableLinks: 3 } }, "low"],
  ["Pineapple shop (not apple)", "https://pineapple-store.com/", { fields: LOGIN }, "low"],
  ["Apply form (not apple)", "https://apply.example.edu/", { fields: LOGIN }, "low"],
  ["Google CDN", "https://storage.googleapis.com/x", {}, "low"],
  ["Google profile image host", "https://lh3.googleusercontent.com/a/photo", {}, "low"],
  ["Outlook web sign-in", "https://outlook.live.com/owa/", { fields: LOGIN, title: "Outlook" }, "low"],
  ["Azure portal sign-in", "https://portal.azure.com/", { fields: LOGIN, title: "Microsoft Azure" }, "low"],
  ["AWS console", "https://signin.aws.amazon.com/", { fields: LOGIN }, "low"],
  ["Home router", "http://192.168.1.1/login", { fields: LOGIN }, "low"],
  ["Localhost dev", "http://localhost:3000/login", { fields: LOGIN }, "low"],
  ["Blog on github.io", "https://someone.github.io/", {}, "low"],
  ["Docs linking 'report.pdf'", "https://example.com/docs", { links: { mismatchedLinks: 0 } }, "low"],

  // ---- Phishing: must be high ----
  ["Brand + hyphen + risky TLD", "https://paypal-secure-login.xyz/", { fields: LOGIN, keywords: { accountThreats: true } }, "high"],
  ["Typosquat paypa1", "https://paypa1.com/signin", { fields: LOGIN }, "high"],
  ["Typosquat gooogle", "https://accounts.gooogle.com/", { fields: LOGIN }, "high"],
  ["Brand as subdomain", "https://www.paypal.com.account-verify.ie/", { fields: LOGIN }, "high"],
  ["Microsoft clone on free hosting", "https://office-login-3f2a.web.app/", { fields: LOGIN, title: "Sign in to your Microsoft account" }, "high"],
  ["Bank clone on IP over HTTP", "http://45.77.12.9/scb/login", { fields: LOGIN }, "high"],
  ["@ trick", "https://www.kasikornbank.com@evil.example/", { fields: LOGIN }, "high"],
  ["Punycode lookalike", "https://xn--pple-43d.com/", { fields: LOGIN, title: "Apple ID" }, "high"],
  ["Card harvest on brand-ish domain", "https://shopee-refund.top/", { fields: CARD, keywords: { urgentLanguage: true } }, "high"],
  ["Login on HTTP posting elsewhere", "http://secure-banking.online/", { fields: { ...LOGIN, formActionExternal: true, formActionDomain: "collect.ru" } }, "high"],
  // Brand-owned public hosting must not be trusted (security review finding #1)
  ["Microsoft clone on Azure blob", "https://evil123.blob.core.windows.net/x/login.html", { fields: LOGIN, title: "Sign in to your Microsoft account" }, "high"],
  ["Office clone on Google Storage", "https://storage.googleapis.com/evil-bucket/office365.html", { fields: LOGIN, title: "Microsoft Office 365 sign in" }, "high"],
  ["PayPal clone on S3", "https://evil-bucket.s3.amazonaws.com/paypal/login.html", { fields: LOGIN, title: "PayPal Log in" }, "high"],
  ["KBank clone on Google Sites", "https://sites.google.com/view/kbank-verify", { fields: LOGIN, title: "KBank verify account" }, "high"],
  ["Google clone on googleusercontent", "https://abc.googleusercontent.com/login", { fields: LOGIN, title: "Sign in - Google" }, "high"],
  ["Login on Azure blob (no brand)", "https://files123.blob.core.windows.net/portal/index.html", { fields: LOGIN }, "medium"],

  // ---- Suspicious, worth a caution ----
  ["Login page on free hosting", "https://my-portal.netlify.app/", { fields: LOGIN }, "medium"],
  ["Plain HTTP login", "http://some-small-shop.com/login", { fields: LOGIN }, "medium"]
];

for (const [name, href, page, expected] of CASES) {
  test(`${expected.toUpperCase().padEnd(6)} ${name}`, () => {
    const r = scan(href, page);
    assert.equal(r.level, expected, `${href} -> ${r.level} (score ${r.score})\n  ${r.reasons.join("\n  ")}`);
  });
}

test("brand matching uses whole tokens, not substrings", () => {
  assert.equal(findBrandImpersonation("pineapple.com"), null);
  assert.equal(findBrandImpersonation("login.microsoftonline.com"), null);
  assert.equal(findBrandImpersonation("scbeasy.com"), null);
  assert.equal(findBrandImpersonation("fiscbank.com"), null); // contains "scb" as substring
  assert.equal(findBrandImpersonation("scb-verify.com")?.brand, "scb");
  assert.equal(findBrandImpersonation("micr0soft.com")?.kind, "typosquat");
});

test("brand names split by hyphens are caught", () => {
  assert.deepEqual(findBrandImpersonation("net-fix-billing.com"), { brand: "netflix", kind: "typosquat" });
  assert.equal(findBrandImpersonation("pay-pal-login.com")?.brand, "paypal");
  assert.equal(findBrandImpersonation("face-book-verify.net")?.brand, "facebook");
  assert.equal(findBrandImpersonation("micro-soft-support.org")?.brand, "microsoft");
  assert.equal(findBrandImpersonation("amaz-on-orders.co")?.brand, "amazon");
});

test("ordinary hyphenated domains are not brand look-alikes", () => {
  for (const host of ["net-work-solutions.com", "face-to-face.org", "pay-later.com", "amazing-race.com",
    "open-office-tools.org", "line-cook.com", "smart-home-hub.io", "book-face.com", "web-design-studio.co"]) {
    assert.equal(findBrandImpersonation(host), null, host);
  }
});
