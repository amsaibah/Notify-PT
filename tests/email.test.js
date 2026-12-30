// Email checks (rules/emailChecks.js). Add a case whenever you find a false alarm or a miss.
import { test } from "node:test";
import assert from "node:assert/strict";
import { assessEmail, headerSignals, parseHeaders, parseAuthResults, parseAddress } from "../rules/emailChecks.js";

const AUTH_PASS = { spf: "pass", dkim: "pass", dmarc: "pass", dkimDomains: [] };
const AUTH_NONE = { spf: "none", dkim: "none", dmarc: "none", dkimDomains: [] };

// [description, email, expected level]
const CASES = [
  // ---- Legitimate ----
  ["PayPal receipt (DMARC pass)", {
    from: { name: "PayPal", address: "service@paypal.com" },
    returnPath: { address: "bounce-123@bounce.paypal.com" },
    auth: { ...AUTH_PASS, dkimDomains: ["paypal.com"] },
    links: [{ href: "https://www.paypal.com/myaccount", text: "www.paypal.com" }]
  }, "low"],
  ["Newsletter via SendGrid with tracking links", {
    from: { name: "Medium Daily Digest", address: "noreply@medium.com" },
    returnPath: { address: "bounces+123@em.sendgrid.net" },
    replyTo: { address: "support@medium.com" },
    auth: { ...AUTH_PASS, dkimDomains: ["medium.com", "sendgrid.net"] },
    links: [{ href: "https://u123.ct.sendgrid.net/ls/click?upn=abc", text: "Read more" }]
  }, "low"],
  ["Friend writing from Gmail", {
    from: { name: "Somchai", address: "somchai.k@gmail.com" },
    returnPath: { address: "somchai.k@gmail.com" },
    auth: AUTH_PASS,
    links: [{ href: "https://www.youtube.com/watch?v=x", text: "check this video" }]
  }, "low"],
  ["Shopee order (Thai domain)", {
    from: { name: "Shopee Thailand", address: "info@shopee.co.th" },
    auth: AUTH_PASS,
    links: [{ href: "https://shopee.co.th/order/123", text: "ดูคำสั่งซื้อ" }]
  }, "low"],
  ["Small company, no DMARC record, normal mail", {
    from: { name: "Ann from Acme", address: "ann@acme-widgets.com" },
    returnPath: { address: "ann@acme-widgets.com" },
    auth: { spf: "pass", dkim: "pass", dmarc: "none", dkimDomains: ["acme-widgets.com"] },
    links: []
  }, "low"],
  ["Small org on its default Microsoft 365 domain", {
    from: { name: "Nok (Finance)", address: "nok@smallshop123.onmicrosoft.com" },
    returnPath: { address: "nok@smallshop123.onmicrosoft.com" },
    auth: { spf: "pass", dkim: "pass", dmarc: "none", dkimDomains: ["smallshop123.onmicrosoft.com"] },
    links: []
  }, "low"],
  ["Headers unavailable, nothing else suspicious", {
    from: { name: "GitHub", address: "noreply@github.com" },
    auth: null,
    links: [{ href: "https://github.com/notifications", text: "View it on GitHub" }]
  }, "low"],

  // ---- Phishing ----
  ["Display name 'PayPal' from a Gmail account", {
    from: { name: "PayPal Security", address: "paypal.security.team2026@gmail.com" },
    auth: AUTH_PASS,
    links: [{ href: "https://paypal-verify.xyz/login", text: "Verify now" }]
  }, "high"],
  ["Lookalike sender domain + fake link", {
    from: { name: "KBank", address: "alert@kasikornbank-th.com" },
    auth: { spf: "pass", dkim: "none", dmarc: "none", dkimDomains: [] },
    links: [{ href: "https://kasikornbank-th.com/verify", text: "www.kasikornbank.com" }]
  }, "high"],
  ["Spoofed paypal.com failing DMARC", {
    from: { name: "PayPal", address: "service@paypal.com" },
    returnPath: { address: "x@mailer.cheap-vps.net" },
    auth: { spf: "fail", dkim: "none", dmarc: "fail", dkimDomains: [] },
    links: [{ href: "http://45.77.12.9/paypal/", text: "Log in" }]
  }, "high"],
  ["Microsoft alert from onmicrosoft tenant", {
    from: { name: "Microsoft 365 Admin", address: "admin@contoso8812.onmicrosoft.com" },
    returnPath: { address: "admin@contoso8812.onmicrosoft.com" },
    auth: { spf: "pass", dkim: "pass", dmarc: "none", dkimDomains: ["contoso8812.onmicrosoft.com"] },
    links: [{ href: "https://evil123.blob.core.windows.net/o365/login.html", text: "Review sign-in" }]
  }, "high"],
  ["Link text shows paypal.com, goes elsewhere", {
    from: { name: "Account Team", address: "notice@acct-services.top" },
    auth: AUTH_NONE,
    links: [{ href: "https://acct-services.top/pp", text: "https://www.paypal.com/signin" }]
  }, "medium"],

  ["Email body contains a fake Notify-PT banner", {
    from: { name: "Billing", address: "billing@invoice-center.top" },
    auth: AUTH_NONE,
    imitatesExtension: true,
    links: []
  }, "medium"],

  // ---- Suspicious ----
  ["Reply-To goes to a personal Gmail (CEO fraud)", {
    from: { name: "CEO Office", address: "ceo@company-group.com" },
    replyTo: { address: "ceo.office.private@gmail.com" },
    auth: { spf: "softfail", dkim: "none", dmarc: "none", dkimDomains: [] },
    links: []
  }, "medium"]
];

for (const [name, email, expected] of CASES) {
  test(`${expected.toUpperCase().padEnd(6)} ${name}`, () => {
    const r = assessEmail(email);
    assert.equal(r.level, expected, `-> ${r.level} (score ${r.score})\n  ${r.reasons.join("\n  ")}`);
  });
}

// ---- Header parsing ----
const RAW = [
  "Delivered-To: me@gmail.com",
  "Return-Path: <bounce@mailer.evil.example>",
  "Authentication-Results: mx.google.com;",
  "       dkim=fail header.i=@paypal.com header.s=pp header.b=abc;",
  "       spf=softfail (google.com: domain of transitioning bounce@mailer.evil.example does not designate 1.2.3.4 as permitted sender) smtp.mailfrom=bounce@mailer.evil.example;",
  "       dmarc=fail (p=REJECT sp=REJECT dis=QUARANTINE) header.from=paypal.com",
  "Authentication-Results: attacker.example; spf=pass; dkim=pass; dmarc=pass",
  "From: \"PayPal\" <service@paypal.com>",
  "Reply-To: help@paypal-support.xyz",
  "Subject: Your account is limited",
  "",
  "Body text: Authentication-Results: mx.google.com; spf=pass"
].join("\r\n");

test("parses folded headers and Gmail's own Authentication-Results", () => {
  const s = headerSignals(RAW);
  assert.deepEqual(s.from, { name: "PayPal", address: "service@paypal.com" });
  assert.equal(s.replyTo.address, "help@paypal-support.xyz");
  assert.equal(s.returnPath.address, "bounce@mailer.evil.example");
  assert.equal(s.auth.spf, "softfail");
  assert.equal(s.auth.dkim, "fail");
  assert.equal(s.auth.dmarc, "fail");
  assert.equal(s.auth.source, "mx.google.com");
});

test("ignores Authentication-Results not written by Gmail (forged pass)", () => {
  const forgedOnly = "Authentication-Results: attacker.example; spf=pass; dkim=pass; dmarc=pass\r\nFrom: a@b.com\r\n\r\n";
  const a = parseAuthResults(parseHeaders(forgedOnly));
  assert.equal(a.spf, null);
  assert.equal(a.dmarc, null);
  assert.equal(a.source, null);
});

test("a planted mx.google.com header below another one is NOT trusted", () => {
  const raw = [
    "Authentication-Results: relay.example; spf=fail",
    "Received: from evil-vps.example (1.2.3.4) by mx.google.com with ESMTP",
    "Authentication-Results: mx.google.com; spf=pass; dkim=pass header.i=@paypal.com; dmarc=pass header.from=paypal.com",
    "From: PayPal <service@paypal.com>", "", "body"].join("\r\n");
  const s = headerSignals(raw);
  assert.equal(s.auth.source, null);
  assert.equal(assessEmail({ ...s, links: [] }).trustedSender, false);
});

test("brand-owned hosting domains are never a trusted sender", () => {
  const pass = { spf: "pass", dkim: "pass", dmarc: "pass", dkimDomains: [] };
  assert.equal(assessEmail({ from: { address: "help@x.blob.core.windows.net" }, auth: pass, links: [] }).trustedSender, false);
  assert.equal(assessEmail({ from: { address: "a@bucket.s3.amazonaws.com" }, auth: pass, links: [] }).trustedSender, false);
  assert.equal(assessEmail({ from: { address: "service@paypal.com" }, auth: pass, links: [] }).trustedSender, true);
});

test("does not read headers from the message body", () => {
  const h = parseHeaders(RAW);
  assert.equal(h["authentication-results"].length, 2); // both in the header block, none from the body
});

test("full spoof from raw headers scores high", () => {
  const r = assessEmail({ ...headerSignals(RAW), links: [] });
  assert.equal(r.level, "high", r.reasons.join("\n"));
});

test("parseAddress handles common formats", () => {
  assert.deepEqual(parseAddress("Bob <BOB@Example.com>"), { name: "Bob", address: "bob@example.com" });
  assert.deepEqual(parseAddress("<a@b.co>"), { name: "", address: "a@b.co" });
  assert.deepEqual(parseAddress("a@b.co"), { name: "", address: "a@b.co" });
  assert.deepEqual(parseAddress("\"Kasikorn, Bank\" <x@kbank.com>"), { name: "Kasikorn, Bank", address: "x@kbank.com" });
});
