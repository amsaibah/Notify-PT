// rules/emailChecks.js
// Pure email checks (no DOM), used by the background for gmail.js and unit-tested in Node.
//
// Same idea as the page rules: an email is phishing when there is a reason to distrust
// the sender (failed authentication, fake or mismatched identity) and/or it pushes the
// reader to a dangerous link. Normal things that legitimate bulk mail does (bounce
// addresses on a mailing service, tracking links) don't count on their own.

import {
  KNOWN_BRANDS, registrableDomain, findBrandImpersonation, analyzeUrl, isFreeHosting
} from "./urlChecks.js";
import { THRESHOLDS } from "./phishingRules.js";

// Personal webmail: anyone can create an account, so a brand never sends from these
export const FREE_MAIL = new Set([
  "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "msn.com",
  "yahoo.com", "ymail.com", "aol.com", "icloud.com", "me.com", "proton.me", "protonmail.com",
  "gmx.com", "gmx.net", "mail.com", "yandex.com", "yandex.ru", "zoho.com", "mail.ru"
]);

// Generic hosting / tenant domains that show up as the real sender of phishing mail.
// (Normal mailing services like SendGrid or Mailchimp are NOT listed: brands use them.)
export const GENERIC_SENDING_HOSTS = new Set([
  "onmicrosoft.com", "secureserver.net", "hostgator.com", "bluehost.com", "contaboserver.net",
  "vultr.com", "linode.com", "ovh.net", "hetzner.com", "your-server.de", "digitalocean.com",
  "amazonaws.com", "herokuapp.com", "000webhostapp.com"
]);

// Only trust authentication results written by Gmail itself. A sender can put a fake
// "Authentication-Results: spf=pass" header in the message; Gmail's own one says mx.google.com.
const TRUSTED_AUTHSERV_IDS = new Set(["mx.google.com"]);

function hostIn(set, domain) {
  const d = String(domain || "").toLowerCase();
  for (const s of set) if (d === s || d.endsWith("." + s)) return true;
  return false;
}

export function isFreeMail(domain) {
  return FREE_MAIL.has(String(domain || "").toLowerCase());
}

export function domainOf(address) {
  const m = String(address || "").toLowerCase().match(/@([a-z0-9.-]+\.[a-z]{2,})\s*>?\s*$/);
  return m ? m[1] : "";
}

/** "PayPal <service@paypal.com>" -> { name: "PayPal", address: "service@paypal.com" } */
export function parseAddress(value) {
  const v = String(value || "").trim();
  const angle = v.match(/^(.*?)<\s*([^<>\s]+@[^<>\s]+)\s*>\s*$/);
  if (angle) {
    return { name: angle[1].trim().replace(/^"(.*)"$/, "$1").trim(), address: angle[2].toLowerCase() };
  }
  const bare = v.match(/[^\s<>"]+@[^\s<>"]+/);
  return { name: "", address: bare ? bare[0].toLowerCase() : "" };
}

/**
 * Parse the header block of a raw message (everything before the first blank line).
 * Returns { name(lowercase): [values in order, top first] }. Folded lines are joined.
 */
export function parseHeaders(raw) {
  const text = String(raw || "").replace(/\r\n/g, "\n");
  const end = text.search(/\n\s*\n/);
  const block = end >= 0 ? text.slice(0, end) : text;
  const unfolded = block.replace(/\n[ \t]+/g, " ");
  const headers = {};
  for (const line of unfolded.split("\n")) {
    const i = line.indexOf(":");
    if (i <= 0) continue;
    const name = line.slice(0, i).trim().toLowerCase();
    if (!/^[a-z0-9-]+$/.test(name)) continue;
    (headers[name] ||= []).push(line.slice(i + 1).trim());
  }
  return headers;
}

/**
 * Read SPF / DKIM / DMARC results from Gmail's own Authentication-Results header.
 * Results: "pass" | "fail" | "softfail" | "neutral" | "none" | "temperror" | "permerror" | null
 */
export function parseAuthResults(headers) {
  const out = { spf: null, dkim: null, dmarc: null, dkimDomains: [], dmarcFrom: "", source: null };
  // Gmail PREPENDS its own Authentication-Results, so only the top-most one can be Gmail's.
  // Anything lower down came with the message and may be forged (a sender can write
  // "mx.google.com; spf=pass" too). If the top one isn't Gmail's, treat auth as unknown.
  const top = (headers["authentication-results"] || []).slice(0, 1);
  for (const value of top) {
    const authserv = value.split(";")[0].trim().split(/\s+/)[0].toLowerCase();
    if (!TRUSTED_AUTHSERV_IDS.has(authserv)) break;
    out.source = authserv;

    const spf = value.match(/\bspf=([a-z]+)/i);
    if (spf) out.spf = spf[1].toLowerCase();

    // A message can carry several DKIM signatures: pass if any passes
    const dkimParts = value.split(";").filter(p => /\bdkim=/i.test(p));
    for (const part of dkimParts) {
      const r = part.match(/\bdkim=([a-z]+)/i)[1].toLowerCase();
      const d = (part.match(/header\.(?:i|d)=@?([a-z0-9.-]+)/i) || [])[1];
      if (d) out.dkimDomains.push(d.toLowerCase());
      if (out.dkim !== "pass") out.dkim = r;
    }

    const dmarc = value.match(/\bdmarc=([a-z]+)/i);
    if (dmarc) out.dmarc = dmarc[1].toLowerCase();
    const hf = value.match(/header\.from=([a-z0-9.-]+)/i);
    if (hf) out.dmarcFrom = hf[1].toLowerCase();
  }
  return out;
}

/** Turn raw headers into the fields assessEmail() needs */
export function headerSignals(raw) {
  const h = parseHeaders(raw);
  const from = parseAddress((h["from"] || [])[0]);
  const replyTo = parseAddress((h["reply-to"] || [])[0]);
  const returnPath = parseAddress((h["return-path"] || [])[0]);
  return {
    from,
    replyTo: replyTo.address ? replyTo : null,
    returnPath: returnPath.address ? returnPath : null,
    auth: parseAuthResults(h)
  };
}

// Brand names appearing as whole words in a display name ("PayPal Support", "KBank")
export function brandsInText(text) {
  const t = String(text || "").toLowerCase();
  return Object.keys(KNOWN_BRANDS).filter(b => new RegExp(`(^|[^a-z])${b}([^a-z]|$)`).test(t));
}

// Display form of a brand key: "kbank" -> "KBank", "paypal" -> "PayPal"
const BRAND_LABELS = { paypal: "PayPal", kbank: "KBank", scb: "SCB", ttb: "ttb", dhl: "DHL", icloud: "iCloud",
  kerryexpress: "Kerry Express", thailandpost: "Thailand Post", bangkokbank: "Bangkok Bank", kasikornbank: "Kasikornbank" };
export const brandLabel = (b) => BRAND_LABELS[b] || (b ? b[0].toUpperCase() + b.slice(1) : b);

const isOfficialFor = (brand, domain) => (KNOWN_BRANDS[brand] || []).includes(registrableDomain(domain));
const officialBrandOf = (domain) =>
  Object.keys(KNOWN_BRANDS).find(b => KNOWN_BRANDS[b].includes(registrableDomain(domain))) || null;

/**
 * @param {object} e
 *   from:       { name, address }            (required)
 *   replyTo:    { name, address } | null
 *   returnPath: { address } | null
 *   auth:       { spf, dkim, dmarc, dkimDomains, source } | null  (null = headers unavailable)
 *   links:      [{ href, text }]
 *   imitatesExtension: true if the email's own text mentions Notify-PT (a fake banner)
 * @returns {{ level, score, reasons, sender, auth, trustedSender }}
 */
export function assessEmail(e = {}) {
  let score = 0;
  const reasons = [];
  const add = (pts, reason) => {
    score += pts;
    reasons.push(reason);
  };

  const fromAddr = String(e.from?.address || "").toLowerCase();
  const fromName = String(e.from?.name || "");
  const fromDomain = domainOf(fromAddr);
  const fromReg = registrableDomain(fromDomain);
  const auth = e.auth || null;
  const freeMail = isFreeMail(fromDomain);

  // Gmail confirmed the From domain is genuine (DMARC aligned pass), and it is a brand's own domain
  const dmarcPass = auth?.dmarc === "pass";
  // ...but never for public hosting under a brand (x.blob.core.windows.net, *.amazonaws.com),
  // same rule as for web pages: anyone can get an address there.
  const trustedSender = dmarcPass && !freeMail && !!officialBrandOf(fromDomain) &&
    !isFreeHosting(fromDomain) && !hostIn(GENERIC_SENDING_HOSTS, fromDomain);

  // ===== 1. Authentication (Gmail's verdicts) =====
  if (auth) {
    if (auth.dmarc === "fail") add(4, `Failed DMARC: this email is not allowed to use the sender address @${fromDomain}`);
    if (auth.spf === "fail") add(2, "Failed SPF: sent from a server the sender's domain does not allow");
    else if (auth.spf === "softfail") add(1, "SPF soft-fail: sent from a server the sender's domain does not list");
    if (auth.dkim === "fail") add(2, "Failed DKIM: the email's signature is invalid (it may have been altered or forged)");
  }

  // ===== 2. Sender identity =====
  const claimed = brandsInText(fromName).filter(b => !isOfficialFor(b, fromDomain) || freeMail);
  if (claimed.length) {
    const b = claimed[0];
    add(4, freeMail
      ? `Sender name says "${fromName}" but it was sent from a personal ${fromDomain} account`
      : `Sender name says "${fromName}" but the address is @${fromDomain}, not ${brandLabel(b)}'s real domain`);
  }

  // Tenant/hosting domains (x.onmicrosoft.com) are owned by the provider, not fakes of it;
  // they are handled by the generic-hosting check below instead.
  const imp = fromDomain && !freeMail && !hostIn(GENERIC_SENDING_HOSTS, fromDomain)
    ? findBrandImpersonation(fromDomain) : null;
  if (imp) {
    add(4, imp.kind === "typosquat"
      ? `Sender domain ${fromReg} is a misspelling of "${brandLabel(imp.brand)}"`
      : `Sender domain ${fromReg} uses the name "${brandLabel(imp.brand)}" but is not ${brandLabel(imp.brand)}'s real domain`);
  }

  const claimedBrand = claimed[0] || imp?.brand || null;

  // Replies going somewhere else is a classic scam setup (you "reply" to the attacker)
  const replyDomain = domainOf(e.replyTo?.address);
  if (replyDomain && registrableDomain(replyDomain) !== fromReg) {
    if (isFreeMail(replyDomain) && !freeMail) {
      add(3, `Replies go to a personal ${replyDomain} account instead of @${fromDomain}`);
    } else if (!trustedSender) {
      add(2, `Replies go to a different domain (${registrableDomain(replyDomain)}) than the sender (${fromReg})`);
    }
  }

  // Bounce address on another domain is normal for mailing services, so only count it
  // when Gmail could NOT confirm the sender (no DMARC pass).
  const rpDomain = domainOf(e.returnPath?.address);
  if (rpDomain && registrableDomain(rpDomain) !== fromReg && auth && !dmarcPass) {
    add(1, `Return-Path (bounce address) is on ${registrableDomain(rpDomain)}, not the sender's domain ${fromReg}`);
  }

  // Actually sent through generic hosting / a throwaway tenant, not a real company mail service
  const infra = [rpDomain, ...(auth?.dkimDomains || [])].filter(Boolean);
  const generic = infra.find(d => hostIn(GENERIC_SENDING_HOSTS, d) || isFreeHosting(d));
  if (generic && !trustedSender) {
    add(claimedBrand ? 3 : 2, claimedBrand
      ? `Sent through a generic hosting provider (${registrableDomain(generic)}), not ${brandLabel(claimedBrand)}'s own mail service`
      : `Sent through a generic hosting provider (${registrableDomain(generic)}), not a company mail service`);
  }

  // A real Notify-PT banner is drawn by the extension OUTSIDE the email. If the email's
  // own content says "Notify-PT", someone is faking our security notice.
  if (e.imitatesExtension) add(4, "This email contains a fake Notify-PT security notice");

  // ===== 3. Links in the email =====
  const links = Array.isArray(e.links) ? e.links.slice(0, 300) : [];
  const seen = { lookalike: null, fakeText: null, ip: null, freeHost: null, shortener: null };
  for (const { href, text } of links) {
    const u = analyzeUrl(href);
    if (!u || !/^https?:$/.test(u.protocol)) continue;
    if (!seen.lookalike && u.lookalikeKind) seen.lookalike = u;
    if (!seen.ip && u.isIpAddress && !u.isPrivateHost) seen.ip = u;
    if (!seen.freeHost && u.onFreeHosting) seen.freeHost = u;
    if (!seen.shortener && u.onShortener) seen.shortener = u;

    // Link TEXT shows a brand's domain but the link goes elsewhere: "www.paypal.com" -> evil.xyz
    // (general text/link mismatches are ignored: newsletters' tracking links do that all the time)
    if (!seen.fakeText) {
      const t = String(text || "").trim().toLowerCase();
      const m = t.length <= 80 && t.match(/^(?:https?:\/\/)?((?:[a-z0-9-]+\.)+[a-z]{2,})(?:[/?#].*)?$/);
      const textBrand = m && officialBrandOf(m[1]);
      if (textBrand && !isOfficialFor(textBrand, u.hostname)) seen.fakeText = { shown: registrableDomain(m[1]), real: u.realDomain };
    }
  }
  if (seen.lookalike) add(3, `Contains a link to ${seen.lookalike.realDomain}, a fake "${brandLabel(seen.lookalike.lookalikeBrand)}" site`);
  if (seen.fakeText) add(3, `A link shows "${seen.fakeText.shown}" but actually goes to ${seen.fakeText.real}`);
  if (seen.ip) add(2, `Contains a link to a bare IP address (${seen.ip.hostname})`);

  // Weak signals: only once something else is already off
  if (score > 0 && !trustedSender) {
    if (seen.freeHost) add(1, `Links to a page on free hosting (${seen.freeHost.hostname})`);
    if (seen.shortener) add(1, "Uses shortened links that hide where they go");
  }

  let level = "low";
  if (score >= THRESHOLDS.high) level = "high";
  else if (score >= THRESHOLDS.medium) level = "medium";

  return {
    level,
    score,
    reasons,
    trustedSender,
    sender: { name: fromName, address: fromAddr, domain: fromDomain },
    auth: auth ? { spf: auth.spf, dkim: auth.dkim, dmarc: auth.dmarc } : null
  };
}
