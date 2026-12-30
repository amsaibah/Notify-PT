// gmail.js
// Runs only on https://mail.google.com. When you open an email it:
//   1. reads the sender (name + address) and the links in the email from the page,
//   2. loads the email's headers from Gmail's own "Show original" view (same as
//      clicking ⋮ > Show original) to get Gmail's SPF / DKIM / DMARC verdicts,
//   3. asks the background to run rules/emailChecks.js, and shows a banner.
// Everything stays on this computer: email data is not stored or sent anywhere.
//
// Gmail's page structure is not a public API. Selectors used (as of 2026):
//   div[data-message-id]   one opened message (value like "#msg-f:1790...")
//   span.gD[email]         the sender, with email="" and name="" attributes
//   div.a3s                the message body (only present when the message is expanded)
// If Gmail changes these, the banner simply stops appearing; nothing else breaks.

(() => {
  if (window.__notifyPtGmail) return;
  window.__notifyPtGmail = true;

  const DEBUG = false;
  const log = (...a) => DEBUG && console.debug("[Notify-PT Gmail]", ...a);

  const results = new Map(); // message id -> assessment (so re-renders don't refetch)
  const inFlight = new Set();
  // Emails whose banner the user shrank with ×. The banner then shows as a small tab
  // that opens it again. Remembered per email, because Gmail re-renders the page constantly.
  const collapsed = new Set();

  // ===== Locating messages =====
  function messageId(msgEl) {
    const v = (msgEl.getAttribute("data-message-id") || "").replace(/^#/, "");
    if (/^msg-[a-z]:\d+$/.test(v)) return v;
    const legacy = msgEl.getAttribute("data-legacy-message-id") || "";
    if (/^[0-9a-f]{8,20}$/i.test(legacy)) {
      try {
        return `msg-f:${BigInt("0x" + legacy).toString()}`;
      } catch {
        // ignore
      }
    }
    return null;
  }

  function senderOf(msgEl) {
    const el = msgEl.querySelector("span.gD[email]") || msgEl.querySelector("h3 [email]");
    if (!el) return null;
    const address = (el.getAttribute("email") || "").trim();
    if (!address.includes("@")) return null;
    return { name: (el.getAttribute("name") || el.textContent || "").trim(), address };
  }

  // The signed-in account's address. Gmail's tab title is "Inbox (3) - you@gmail.com - Gmail".
  // Messages you sent yourself (e.g. your replies in a thread) don't need checking.
  function myAddress() {
    const m = document.title.match(/[\w.+-]+@[\w-]+(\.[\w-]+)+/);
    return m ? m[0].toLowerCase() : "";
  }

  function isMine(from) {
    const me = myAddress();
    return !!me && from.address.toLowerCase() === me;
  }

  // Stable key for an opened message (used for the result cache and the shrunk state)
  function keyOf(msgEl, body, from) {
    return messageId(msgEl) || `${from?.address}|${body?.textContent.length}`;
  }

  function linksOf(body) {
    return Array.from(body.querySelectorAll("a[href]"))
      .slice(0, 300)
      .map(a => ({ href: a.getAttribute("href") || "", text: (a.textContent || "").trim().slice(0, 200) }))
      .filter(l => /^https?:\/\//i.test(l.href));
  }

  // ===== Loading headers from "Show original" =====
  function accountPath() {
    const m = location.pathname.match(/^\/mail\/u\/(\d+)\//);
    return `/mail/u/${m ? m[1] : 0}/`;
  }

  // Gmail's per-account key ("ik") that the Show original URL needs
  let ikCache;
  function findIk() {
    if (ikCache !== undefined) return ikCache;
    ikCache = null;
    const link = document.querySelector('a[href*="ik="]');
    const fromLink = link && (link.getAttribute("href").match(/[?&]ik=([0-9a-f]{6,16})/) || [])[1];
    if (fromLink) return (ikCache = fromLink);
    for (const s of document.scripts) {
      const t = s.textContent;
      if (!t || !t.includes("GLOBALS")) continue;
      const m = t.match(/GLOBALS\s*=\s*\[(?:[^\[\],]*,){9}\s*"([0-9a-f]{6,16})"/);
      if (m) return (ikCache = m[1]);
    }
    return ikCache;
  }

  // Fetch only the start of the Show original page (headers come first; the full
  // message can be megabytes with attachments) and pull out the header block.
  async function fetchHeaderBlock(url) {
    const res = await fetch(url, { credentials: "same-origin", signal: AbortSignal.timeout(10000) });
    if (!res.ok || !res.body) return null;
    const reader = res.body.getReader();
    const dec = new TextDecoder();
    let html = "";
    try {
      while (html.length < 512 * 1024) {
        const { done, value } = await reader.read();
        if (done) break;
        html += dec.decode(value, { stream: true });
        const i = html.indexOf("raw_message_text");
        if (i >= 0 && /\r?\n\r?\n/.test(html.slice(i))) break;
      }
    } finally {
      reader.cancel().catch(() => {});
    }

    const start = html.indexOf("raw_message_text");
    if (start < 0) return null;
    const open = html.indexOf(">", start);
    let chunk = html.slice(open + 1);
    const end = chunk.search(/\r?\n\r?\n/);
    if (end >= 0) chunk = chunk.slice(0, end);
    // Decode HTML entities safely (DOMParser documents never run scripts)
    const text = new DOMParser().parseFromString(`<pre>${chunk}</pre>`, "text/html").body.textContent || "";
    return /^from:/im.test(text) ? text.slice(0, 64 * 1024) : null;
  }

  async function fetchRawHeaders(id) {
    const ik = findIk();
    const base = `${accountPath()}?view=om&permmsgid=${encodeURIComponent(id)}`;
    const urls = ik ? [`${accountPath()}?ik=${ik}&view=om&permmsgid=${encodeURIComponent(id)}`, base] : [base];
    for (const url of urls) {
      try {
        const h = await fetchHeaderBlock(url);
        if (h) return h;
      } catch (err) {
        log("header fetch failed", err);
      }
    }
    return null;
  }

  // ===== Banner =====
  const STYLE = `
    :host { all: initial; display: block; margin: 0 0 12px; font-family: "Google Sans", Roboto, Arial, sans-serif; }
    .box { border-radius: 8px; padding: 10px 14px; font-size: 13px; line-height: 1.45; position: relative; }
    .high { background: #fce8e6; border: 1px solid #d93025; color: #5f1410; }
    .medium { background: #fef7e0; border: 1px solid #f29900; color: #5c3c00; }
    .low { background: #e6f4ea; border: 1px solid #81c995; color: #0d3d1e; padding: 6px 14px; }
    .title { font-weight: 600; font-size: 14px; padding-right: 22px; }
    .low .title { font-size: 13px; font-weight: 500; }
    .advice { margin-top: 4px; }
    ul { margin: 6px 0 0; padding-left: 18px; }
    li { margin: 2px 0; }
    details { margin-top: 6px; font-size: 12px; opacity: .85; }
    summary { cursor: pointer; }
    .close { position: absolute; top: 4px; right: 6px; border: 0; background: none; font-size: 16px;
             cursor: pointer; color: inherit; opacity: .6; line-height: 1; padding: 2px 4px; }
    .close:hover { opacity: 1; }
    .chip { display: inline-block; border-radius: 12px; padding: 2px 10px; font-size: 12px;
            cursor: pointer; border: 1px solid; background: none; font-family: inherit; }
    .chip.high { background: #fce8e6; border-color: #d93025; color: #5f1410; font-weight: 600; }
    .chip.medium { background: #fef7e0; border-color: #f29900; color: #5c3c00; }
    .chip.low { background: #e6f4ea; border-color: #81c995; color: #0d3d1e; }
    .chip:hover { filter: brightness(.96); }
  `;

  function authLine(auth) {
    if (!auth) return "Sender authentication (SPF / DKIM / DMARC) could not be read for this email.";
    const f = (v) => v || "not checked";
    return `Gmail's checks: SPF ${f(auth.spf)} · DKIM ${f(auth.dkim)} · DMARC ${f(auth.dmarc)}`;
  }

  function el(tag, cls, text) {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text != null) e.textContent = text;
    return e;
  }

  const CHIP_TEXT = {
    high: "⚠️ Notify-PT: phishing warning (click to show)",
    medium: "⚠️ Notify-PT: be careful (click to show)",
    low: "Notify-PT: no warning signs (click to show)"
  };

  function renderBanner(msgEl, body, r, key) {
    msgEl.querySelectorAll(".notify-pt-email-banner").forEach(b => b.remove());

    const host = el("div", "notify-pt-email-banner");
    const root = host.attachShadow({ mode: "closed" });
    root.appendChild(el("style", null, STYLE));

    if (collapsed.has(key)) {
      // Shrunk: a small tab that opens the full banner again
      const chip = el("button", `chip ${r.level}`, CHIP_TEXT[r.level] || CHIP_TEXT.low);
      chip.addEventListener("click", () => {
        collapsed.delete(key);
        renderBanner(msgEl, body, r, key);
      });
      root.appendChild(chip);
      body.parentNode.insertBefore(host, body);
      return;
    }

    const box = el("div", `box ${r.level}`);
    let title;
    if (r.level === "high") title = "⚠️ Notify-PT: This email looks like PHISHING";
    else if (r.level === "medium") title = "⚠️ Notify-PT: Be careful with this email";
    // Deliberately no "verified" claim: anything drawn inside Gmail can be imitated by
    // an email's own HTML. The authoritative verdict is the toolbar badge / popup.
    else title = "Notify-PT: no warning signs found (not a guarantee)";
    box.appendChild(el("div", "title", title));

    if (r.level !== "low") {
      box.appendChild(el("div", "advice",
        "The real Notify-PT result is also on the extension's toolbar icon. " +
        "A security notice inside the email itself is NOT from Notify-PT."));
    }
    if (r.level === "high") {
      box.appendChild(el("div", "advice",
        "Don't click links, open attachments or reply with passwords, OTP codes or bank details. " +
        "If unsure, contact the company using its official app or website."));
    } else if (r.level === "medium") {
      box.appendChild(el("div", "advice", "Check the sender and links carefully before you act on this email."));
    }

    if (r.reasons?.length && r.level !== "low") {
      const ul = el("ul");
      r.reasons.slice(0, 5).forEach(x => ul.appendChild(el("li", null, x)));
      box.appendChild(ul);
    }

    const details = el("details");
    details.appendChild(el("summary", null, "Technical details"));
    details.appendChild(el("div", null, `From: ${r.sender.name ? r.sender.name + " " : ""}<${r.sender.address}>`));
    details.appendChild(el("div", null, authLine(r.auth)));
    details.appendChild(el("div", null, `Risk score: ${r.score}`));
    box.appendChild(details);

    const close = el("button", "close", "×");
    close.title = "Shrink";
    close.addEventListener("click", () => {
      collapsed.add(key);
      renderBanner(msgEl, body, r, key);
    });
    box.appendChild(close);

    root.appendChild(box);
    body.parentNode.insertBefore(host, body);
  }

  // Text copying our banner ("Notify-PT: Sender verified…") inside an email is a fake.
  // Just mentioning Notify-PT (e.g. GitHub mail about this repo) is fine.
  const FAKE_BANNER = /notify[\s-]?pt\s*[:\-–]\s*(sender verified|verified sender|no warning signs|this email (looks|is) (safe|like)|be careful|safe to)/i;
  function imitatesBanner(body) {
    return FAKE_BANNER.test(body.textContent || "");
  }

  // ===== Main loop =====
  async function processMessage(msgEl) {
    const body = msgEl.querySelector("div.a3s");
    if (!body || msgEl.querySelector(".notify-pt-email-banner")) return; // collapsed or done

    const id = messageId(msgEl);
    const from = senderOf(msgEl);
    if (!from) return; // not fully rendered yet; the observer will call again
    if (isMine(from)) return; // your own message (e.g. a reply you sent)
    const key = keyOf(msgEl, body, from);

    const cached = results.get(key);
    if (cached) return renderBanner(msgEl, body, cached, key);
    if (inFlight.has(key)) return;
    inFlight.add(key);

    try {
      const rawHeaders = id ? await fetchRawHeaders(id) : null;
      log("headers", id, rawHeaders ? "loaded" : "unavailable");
      const res = await chrome.runtime.sendMessage({
        type: "email_signals",
        email: { from, rawHeaders, links: linksOf(body), imitatesExtension: imitatesBanner(body) }
      });
      if (!res?.ok) return;
      results.set(key, res.result);
      if (msgEl.isConnected) renderBanner(msgEl, body, res.result, key);
      reportStatus();
    } catch (err) {
      log("check failed", err); // e.g. extension reloaded: just skip
    } finally {
      inFlight.delete(key);
    }
  }

  // Tell the background the worst result among the emails currently open, so the
  // verdict also shows on the toolbar badge, the popup and (for HIGH) a Chrome
  // notification: places an email's HTML cannot imitate.
  const RANK = { low: 0, medium: 1, high: 2 };
  let lastStatus = "";
  function reportStatus() {
    let worst = null;
    for (const msgEl of document.querySelectorAll("div[data-message-id], div[data-legacy-message-id]")) {
      const body = msgEl.querySelector("div.a3s");
      if (!body) continue; // collapsed message
      const r = results.get(keyOf(msgEl, body, senderOf(msgEl)));
      if (r && (!worst || RANK[r.level] > RANK[worst.level])) worst = r;
    }
    const status = worst
      ? { level: worst.level, sender: worst.sender.address, reason: worst.reasons[0] || "" }
      : null;
    const key = JSON.stringify(status);
    if (key === lastStatus) return;
    lastStatus = key;
    try {
      chrome.runtime.sendMessage({ type: "email_status", status }).catch(() => {});
    } catch { /* extension reloaded */ }
  }

  // After the extension is reloaded or updated, this old copy of the script is cut
  // off ("Extension context invalidated"): stop watching Gmail instead of erroring.
  // Refreshing Gmail loads the new version.
  function extensionAlive() {
    try { return !!chrome.runtime?.id; } catch { return false; }
  }

  function scan() {
    if (!extensionAlive()) { gmailObserver.disconnect(); return; }
    document.querySelectorAll("div[data-message-id], div[data-legacy-message-id]").forEach(processMessage);
    reportStatus();
  }

  let timer = null;
  const gmailObserver = new MutationObserver(() => {
    clearTimeout(timer);
    timer = setTimeout(scan, 400);
  });
  gmailObserver.observe(document.body, { childList: true, subtree: true });
  scan();
})();
