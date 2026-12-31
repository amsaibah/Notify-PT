// Notify-PT phishing check for AI agents (source).
// The build (scripts/build-skill.mjs) bundles this file with the rules in rules/ into one
// self-contained script, because agent skills run each script on its own.
//
// Usage:
//   node notify-pt-check.mjs url <url>
//   node notify-pt-check.mjs email <file>     (raw email: headers, optionally with body)
//   node notify-pt-check.mjs email -          (read the raw email from stdin)
//
// Prints JSON. Never opens the link or contacts any server: everything is checked offline.

import { readFileSync } from "node:fs";
import { analyzeUrl } from "../rules/urlChecks.js";
import { assessPhishingRisk } from "../rules/phishingRules.js";
import { assessEmail, headerSignals } from "../rules/emailChecks.js";

const MAX_EMAIL_BYTES = 2 * 1024 * 1024;
const MAX_LINKS = 300;

function checkUrl(input) {
  const raw = String(input || "").trim();
  const withScheme = /^[a-z][a-z0-9+.-]*:/i.test(raw) ? raw : `https://${raw}`;
  const url = analyzeUrl(withScheme);
  if (!url || !url.hostname) return { type: "url", error: "Not a valid web address", input: raw.slice(0, 300) };

  const page = { hostname: url.hostname, protocol: new URL(withScheme).protocol };
  const linkOnly = assessPhishingRisk({ url, page });
  // The page itself isn't loaded, so also show the result if it turns out to ask for a password
  const ifLogin = assessPhishingRisk({ url, page, fields: { hasPasswordField: true } });

  return {
    type: "url",
    url: withScheme.slice(0, 500),
    hostname: url.hostname,
    realDomain: url.realDomain,
    officialBrandDomain: !!url.isOfficialBrandDomain,
    level: linkOnly.level,
    score: linkOnly.score,
    reasons: linkOnly.reasons,
    ifPageAsksForPassword: { level: ifLogin.level, score: ifLogin.score, reasons: ifLogin.reasons },
    note: "Only the address was checked; the page was not opened. Risk rises if the page asks for a password, card or OTP."
  };
}

// Links in the message body (HTML anchors and bare URLs)
function linksIn(body) {
  const links = [];
  const seen = new Set();
  const push = (href, text) => {
    const h = String(href || "").replace(/&amp;/g, "&").trim();
    if (!/^https?:\/\//i.test(h) || seen.has(h + "|" + text) || links.length >= MAX_LINKS) return;
    seen.add(h + "|" + text);
    links.push({ href: h.slice(0, 2048), text: String(text || "").slice(0, 200) });
  };
  for (const m of body.matchAll(/<a\b[^>]*?href\s*=\s*["']([^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi)) {
    push(m[1], m[2].replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim());
  }
  for (const m of body.matchAll(/https?:\/\/[^\s"'<>()]+/gi)) push(m[0], "");
  return links;
}

function checkEmail(raw) {
  const text = String(raw || "").replace(/\r\n/g, "\n").slice(0, MAX_EMAIL_BYTES);
  const split = text.search(/\n\s*\n/);
  const body = split >= 0 ? text.slice(split) : "";
  const h = headerSignals(text);
  if (!h.from?.address) {
    return { type: "email", error: "No From header found. Paste the full original message (in Gmail: Show original)." };
  }
  const result = assessEmail({
    from: h.from,
    replyTo: h.replyTo,
    returnPath: h.returnPath,
    auth: h.auth?.source ? h.auth : null,
    links: linksIn(body),
    imitatesExtension: false
  });
  return {
    type: "email",
    from: h.from,
    replyTo: h.replyTo,
    returnPath: h.returnPath,
    authentication: h.auth?.source
      ? { checkedBy: h.auth.source, spf: h.auth.spf, dkim: h.auth.dkim, dmarc: h.auth.dmarc }
      : null,
    level: result.level,
    score: result.score,
    reasons: result.reasons,
    note: h.auth?.source
      ? "Authentication results come from the receiving mail server's own header."
      : "No trusted authentication results found (only Gmail's own Authentication-Results header is trusted, because senders can fake lower ones). SPF/DKIM/DMARC were not judged."
  };
}

function main(argv) {
  const [mode, arg] = argv;
  if (mode === "url" && arg) return checkUrl(arg);
  if (mode === "email" && arg) {
    const raw = arg === "-" ? readFileSync(0, "utf8") : readFileSync(arg, "utf8");
    return checkEmail(raw);
  }
  return { error: "Usage: node notify-pt-check.mjs url <url> | email <file|->" };
}

try {
  const out = main(process.argv.slice(2));
  console.log(JSON.stringify(out, null, 2));
  process.exitCode = out.error ? 1 : 0;
} catch (err) {
  console.log(JSON.stringify({ error: String(err?.message || err).slice(0, 300) }));
  process.exitCode = 1;
}
