# Accuracy Improvements: Work Log

This file records the work on the `accuracy-improvements` branch: what changed, why, how to test it, and what's still left to do. Add a new entry to the **Log** at the bottom each time something changes.

---

## 1. Goal

Make Notify-PT's phishing detection more accurate:

- **Fewer false alarms.** Real banks and login pages shouldn't be flagged just because they have a password box or use words like "urgent" or "security".
- **Fewer misses.** Catch fake domains (`paypa1.com`, `paypal-secure-login.xyz`), brand names used on someone else's domain, free-hosting clones, `@` tricks and punycode look-alikes.

---

## 2. Status

- Developed on the `accuracy-improvements` branch, based on `dev`.
- Merged into `dev` in PR #2 and released to `main` in PR #3 (2026-12-31).
- The earlier URL-check commits on `main` (`e262a95`, `563f6e6`) are included in improved form in `rules/urlChecks.js` and `rules/phishingRules.js`.

---

## 3. What changed

### New files
| File | Purpose |
|---|---|
| `rules/urlChecks.js` | URL and hostname checks that don't touch the page, so they can be tested in Node. |
| `tests/rules.test.js` | 30 test cases covering real sites (should be low), phishing pages (should be high) and suspicious pages (should be medium). |
| `package.json` | Adds `npm test`, which runs `node --test tests/rules.test.js`. |
| `docs/accuracy-improvements.md` | This file. |
| `rules/emailChecks.js` | Email checks for Gmail (sender, SPF/DKIM/DMARC, Reply-To, Return-Path, links). See section 4b. |
| `gmail.js` | Runs only on Gmail; shows a warning banner on opened emails. See section 4b. |
| `tests/email.test.js` | 17 email test cases plus header-parsing tests. |
| `ai-proxy/.env.example` | Template for the AI proxy settings. |

### Changed files

**`rules/phishingRules.js`: new scoring logic**

Core idea: **phishing = a reason to distrust the site + the page asks for secrets.** Neither one is enough on its own.

1. **URL red flags**
   | Points | Check |
   |---|---|
   | +4 | Brand misspelling (typosquat) or brand name in someone else's domain |
   | +4 | `@` in the URL |
   | +3 | Public IP address used instead of a domain |
   | +2 | Punycode (look-alike characters) |
   | +1 each | Free hosting, risky TLD, very long hostname or many subdomains, URL shortener |
2. **Page title impersonation (+4).** The title names a brand like "Microsoft" but the site isn't that brand's domain, and the page asks for secrets.
3. **Asking for a password, card number or OTP code (only on sites not on the official brand list)**
   | Points | Check |
   |---|---|
   | +3 | Asks over plain HTTP (local addresses excluded) |
   | +3 | Form sends data to `mailto:`, `data:` or `javascript:` |
   | +2 | Form sends data to a different site |
   | +3 / +2 | Strong / some URL red flags on the same page |
4. **Supporting signals.** These only count once something else is already suspicious: account threats (+2), urgent language (+1), links whose text doesn't match where they go (+1), shortened links (+1).
5. **Executable download links:** +3 if the page is already suspicious, +1 otherwise.

**Levels:** score ≥ 7 is **high**, ≥ 3 is **medium**, anything lower is **low** (set in `THRESHOLDS`).

Official brand domains (from the `KNOWN_BRANDS` list) are trusted. Local addresses (`localhost`, `192.168.x.x`, etc.) aren't flagged for HTTP or IP.

**`rules/urlChecks.js`: details**
- `KNOWN_BRANDS`: brands that are often faked, with all their real domains. Covers global brands plus Thai banks, Shopee, Lazada, Kerry, Thailand Post, Agoda and others.
- Brand names are matched as **whole parts of the domain** (split on `.` and `-`), not as text anywhere inside it. So `pineapple.com` isn't treated as "apple" and `fiscbank.com` isn't treated as "scb".
- Catches number and letter swaps (`paypa1` → `paypal`, `g00gle` → `google`, `rn` → `m`) and near-miss spellings (`gooogle`, `gogole`).
- Reads multi-part country endings correctly (`co.th`, `co.uk`, `com.au`, …), so the real domain comes out right.
- Lists of URL shorteners, risky TLDs and free-hosting services.

**`content.js`: better page signals**
- Doesn't run twice on the same page; a second injection triggers a rescan instead.
- Ignores hidden fields. Only visible inputs count.
- Recognises card fields (`cc-number`, `cvv`, `เลขบัตร` …) and OTP fields (`one-time-code`, `otp`, `รหัส OTP` …).
- Reads a larger sample of page text (5,000 characters instead of 800).
- More reliable checks for executable download links, with fewer false matches on ordinary file names.

**`background.js`**
- Uses `analyzeUrl()` on the real tab URL instead of trusting what the page reports.
- **Only scores the main page.** Embedded ads and other frames used to overwrite the tab's result.
- **Handles one scan at a time per tab.** Scans that ran at the same time used to overwrite each other and break the notification cooldown.
- Detects brand names in the page title (`titleBrands`).
- Keeps the cooldown and dismiss state while you stay on the same site, and resets it when the site changes.
- The Gemini AI explanation runs in the background and no longer delays the result.
- Clears a tab's stored state when the tab closes.
- Dropped support for the old `SECURITY_SIGNALS` message format.

**`popup/popup.js`**
- Renamed labels: "Urgency Keywords" → "Threat / Urgency Phrases", "Suspicious Downloads" → "Executable Downloads".
- Added the missing `toThaiLevel()` helper. **Copy Report** (`buildReport`) already called it, so before this change that button crashed with a ReferenceError.

---

## 4. How to test (no commit needed)

### Automated tests
```
npm test
```
Latest result: **60 / 60 passing** (2026-12-30): 39 web page tests and 21 email tests. The same checks run on GitHub for every push (`.github/workflows/ci.yml`).

When you find a false alarm or a missed phishing page, add it as a case in `tests/rules.test.js` so the problem can't come back unnoticed.

### In Chrome
1. Open `chrome://extensions` and turn on **Developer mode**.
2. Click **Load unpacked** and select the project folder. If it's already loaded, click **reload ↻**.
3. Visit real sites (google.com, bank logins, shopee.co.th, github.com). They should all show **Low**.
4. For phishing examples, use phishing quiz sites or locally made test pages. Don't visit live phishing sites.
5. To see errors, click **Service worker** on the extension's card in `chrome://extensions`.
6. After every code change, click **reload ↻** and refresh the page you're testing.

### AI explanation (optional)
On High-risk pages the extension calls `http://localhost:3000/scan`, the server in `ai-proxy/`. One-time setup:
1. Copy `ai-proxy/.env.example` to `ai-proxy/.env`.
2. Set `GEMINI_API_KEY` to your Gemini key.
3. Set `PROXY_TOKEN` to a random secret. You can generate one with:
   `node -e "console.log(require('crypto').randomBytes(24).toString('hex'))"`
4. Optional: set `ALLOWED_EXTENSION_ID` to the extension's ID from `chrome://extensions`, so only your copy of the extension can call the proxy.

Then start it:
```
cd ai-proxy
npm install
npm start
```
In the extension popup, open **AI Settings**, tick **Enable AI**, paste the same `PROXY_TOKEN` into **Token**, and click **Save**. If the server isn't running, the extension still works without the AI text.

The old token `blue-team-ploy` no longer works, and the extension clears it from existing installs.

### In Gmail
1. Reload the extension, then reload Gmail (`mail.google.com`).
2. Open any email. A banner should appear above the message: green "no warning signs found (not a guarantee)", or amber/red with reasons. For amber/red emails the toolbar icon should also show `?` / `!`, and a High email shows a Chrome notification.
3. Expand **Technical details**. It should show "Gmail's checks: SPF … DKIM … DMARC …". If it says "could not be read", loading the headers failed (see section 4b, limitations).
4. Compare with Gmail's own data: on the email, click **⋮ > Show original**. The SPF/DKIM/DMARC values at the top should match the banner.
5. For phishing examples, use emails already in your Spam folder. Don't click their links.

---

## 4b. Gmail email checks (added 2026-12-30)

When you open an email in Gmail on the web, the extension shows a banner above it. Nothing needs to be copied or pasted.

**How it works**
1. `gmail.js` reads the sender (name and address) and the links in the opened email from the page.
2. It loads the email's headers from Gmail's own **Show original** view (the same page as ⋮ > Show original), reading only the start of the page so large attachments aren't downloaded.
3. The background runs `rules/emailChecks.js` and sends back the result, which `gmail.js` shows as a banner.

**Privacy:** the email data never leaves the browser. It isn't stored, logged, or sent to the AI proxy or anywhere else.

**Checks and points** (same levels as web pages: 3+ medium, 7+ high)
| Points | Check |
|---|---|
| +4 | DMARC failed (the email isn't allowed to use its From domain) |
| +2 / +1 | SPF fail / soft-fail |
| +2 | DKIM failed |
| +4 | Sender name claims a brand ("PayPal Security") but the address isn't that brand's domain, or is a personal Gmail/Outlook/Yahoo account |
| +4 | Sender domain is a misspelling of a brand, or uses a brand name (`kasikornbank-th.com`) |
| +3 / +2 | Reply-To goes to a personal webmail account / to a different domain |
| +1 | Return-Path on a different domain (only when Gmail couldn't confirm the sender with DMARC, since mailing services do this normally) |
| +3 / +2 | Sent through generic hosting or a throwaway tenant (`onmicrosoft.com`, VPS hosts, free hosting); 3 if the sender also claims a brand |
| +3 | A link goes to a fake brand site |
| +3 | A link's text shows a brand's domain ("www.paypal.com") but it goes elsewhere |
| +2 | A link goes to a bare IP address |
| +1 each | Links to free hosting or URL shorteners (only once something else is already off) |

**Things it deliberately doesn't flag:** newsletters sent through SendGrid or Mailchimp (bounce address and tracking links on another domain), friends writing from Gmail, and small companies without DMARC. All of these are covered by tests.

**Security details**
- Only the `Authentication-Results` header written by Gmail (`mx.google.com`) is trusted. Senders can add a fake "spf=pass" header, and that is ignored (there's a test for this).
- The background only accepts email checks from Gmail's main frame (`https://mail.google.com/`).
- The banner is built with `textContent` inside a closed Shadow DOM, so email content can't inject HTML into it, and Gmail's styles don't affect it.

**Your own messages are skipped:** messages sent from the signed-in account (read from Gmail's tab title, e.g. your replies in a thread) get no banner and aren't checked. Send-as aliases aren't recognised yet.

**Shrinking a banner:** clicking × shrinks it to a small coloured tab ("⚠️ Notify-PT: phishing warning (click to show)"). Clicking the tab opens the full banner again. The shrunk state is remembered for that email until Gmail is reloaded, and the toolbar badge still shows the result.

**Limitations**
- Gmail's page structure isn't a public API. The selectors used are `div[data-message-id]`, `span.gD[email]` and `div.a3s`. If Google changes them, the banner stops appearing (nothing else breaks), and the selectors at the top of `gmail.js` need updating.
- Loading the headers needs Gmail's internal account key (`ik`), read from the page. If that fails, the banner still shows the sender and link checks, and says the authentication results couldn't be read.
- Only Gmail on the web. The Gmail and Outlook phone apps can't be covered by a browser extension. Outlook on the web would need its own script.
- Tested against a simulated Gmail page (jsdom) and with unit tests. **Not yet tested in real Gmail.**

---

## 5. Known issues and to-do

- [ ] Test in Chrome on real sites and record any false alarms or misses here.
- [x] Fix the security review findings (section 6).
- [x] Gemini key works (2026-12-30). The default model changed to `gemini-3.5-flash-lite` because Google retired `gemini-2.5-flash-lite` for new users (it returned HTTP 404).
- [x] **Ask AI** shows an explanation in the real popup (2026-12-30).
- [ ] `content.js` keeps its own copies of the domain-ending and URL-shortener lists, because content scripts can't import modules. Keep them in step with `rules/urlChecks.js`.
- [x] Banner appears in real Gmail (2026-12-30: selectors confirmed on a Spam-folder email).
- [ ] Confirm headers load in real Gmail: **Technical details** on the banner should show SPF/DKIM/DMARC values, not "could not be read".
- [ ] Test hidden login forms in Chrome: a login form inside an iframe, and one inside a web component (shadow DOM).
- [ ] Check real Gmail raw messages ("Show original") to confirm Gmail's `Authentication-Results` is always the top-most one.
- [ ] On GitHub: turn on secret scanning push protection (Settings > Code security).
- [ ] Later: a paste-headers box in the popup for other email providers, and Outlook on the web.
- [ ] The `KNOWN_BRANDS` list needs to grow (more Thai banks, government sites, delivery services).
- [ ] Commit the work and open a pull request into `dev`.

---

## 6. Security review (2026-12-30)

**All 9 findings fixed on 2026-12-30** (see "Fixes" below). Findings, most serious first:

| # | Severity | Finding | Where |
|---|---|---|---|
| 1 | High | **Detection bypass.** The trusted brand domain list includes hosting services anyone can upload to (`windows.net`, `googleapis.com`, `amazonaws.com`, `googleusercontent.com`, and `sites.google.com` through `google.com`). Login clones hosted there score **low**, which was checked by running them through the rules. | `rules/urlChecks.js` `KNOWN_BRANDS`; `rules/phishingRules.js` (`trusted`) |
| 2 | High | **AI proxy is open to any website and anyone on the same network.** CORS allows every origin (`origin: true`), the token `blue-team-ploy` is hard-coded in the public repo, and the server listens on all network interfaces. Others can use up your Gemini quota. | `ai-proxy/server.js:27-32, 66, 162` |
| 3 | Medium | **Proxy forwards anything to Gemini.** The whole request body goes into the prompt, with no checks, size limit or rate limit. Gemini error text is passed back to the caller. | `ai-proxy/server.js:80-94, 134-137` |
| 4 | Medium | **A phishing page can block the warning or avoid detection.** The warning listeners are added late, on `document`, so the page can stop them firing with its own listener on `window`. Rescans stop after 60 seconds, so a login form shown later isn't seen. | `content.js:231-255, 267` |
| 5 | Low | Popup-only messages (`GET_TAB_STATE`, `REQUEST_GEMINI_ADVICE`) don't check who sent them, and accept any `tabId`. | `background.js:246-289` |
| 6 | Low | Gemini API key sent in the URL instead of a header. Unused `callGemini()` reads an API key from `chrome.storage.sync`, which isn't encrypted and syncs to the user's Google account. | `ai-proxy/server.js:111`; `background.js:19-27, 87-137` |
| 7 | Low | The proxy URL setting accepts remote `http://` addresses, so visited hostnames could be sent unencrypted. | `popup/popup.js:493` |
| 8 | Low | The popup and background both overwrite the whole saved state, so clicking "Dismiss 10 minutes" can be lost. | `popup/popup.js:358`; `background.js` `handleSignals` |
| 9 | Low | Broader permissions than needed (`tabs`; `scripting` could be replaced by `activeTab`). Proxy dependencies haven't been audited (`npm audit`). | `manifest.json`; `ai-proxy/package.json` |

### Fixes

| # | What was done | How it was checked |
|---|---|---|
| 1 | Cloud storage and app hosting owned by brands (`storage.googleapis.com`, `*.blob.core.windows.net`, `*.s3.amazonaws.com`, `googleusercontent.com`, `sites.google.com`, `azurewebsites.net` and others) added to `FREE_HOSTING`. A page is now "official" only if it's on a brand's own domain **and** not on public hosting. A brand name in the title on public hosting always counts as impersonation. | 9 new tests: 5 clone pages now **high**, 1 unbranded login **medium**, 3 real Google/Microsoft pages still **low** |
| 2 | Proxy listens on `127.0.0.1` only. Requests from any origin other than a `chrome-extension://` page are rejected by the server (not just by CORS), and can optionally be locked to one extension ID with `ALLOWED_EXTENSION_ID`. The token now comes from `PROXY_TOKEN` in `.env` and is compared in constant time; if it's missing, a random one is generated and printed. The `blue-team-ploy` default was removed from the extension and cleared from existing installs. Added `ai-proxy/.env.example`. | Live test against the local server: missing or wrong token → 403, website origin → 403, website preflight → 403, server only listening on `127.0.0.1` |
| 3 | Request body limited to 8 KB. The summary is rebuilt from known fields only (hostname format checked, level from a fixed list, max 6 reasons of up to 160 characters). The prompt marks page data as untrusted and tells Gemini not to follow instructions in it. Rate limit of 20 requests per minute (`RATE_LIMIT_PER_MIN`). Gemini errors are logged on the server only; the caller gets a generic message. 20-second timeout and an output length cap. | Live test: invalid hostname → 400, 20 KB body → 413, requests over the limit → 429 |
| 4 | Warning listeners are registered immediately at `document_start` on `window` in the capture phase, before any page script can add its own. The watcher no longer stops after 60 seconds; after the first minute it rescans only when inputs or forms are added. Clicking into a password, card or OTP field triggers a rescan, and the warning shows if the result is High. Text boxes disguised as password fields (CSS `-webkit-text-security` or a password `autocomplete`) now count as password fields. | Syntax check; needs a manual check in Chrome |
| 5 | `GET_TAB_STATE`, `REQUEST_GEMINI_ADVICE` and the new `DISMISS_TAB` are only accepted from the extension's own popup page. | Test with fake Chrome APIs: messages from content scripts are rejected |
| 6 | API key sent to Gemini in the `x-goog-api-key` header. Unused `callGemini()` removed, and any `geminiApiKey` stored by old versions is deleted on install or update. | Code check |
| 7 | Proxy URL must be `https://`, or `http://` on `localhost`/`127.0.0.1` only, and can't contain a username or password. Checked when saving in the popup and again in `ai/geminiClient.js` before sending. | Code check |
| 8 | Each tab's state has its own storage key (`tab:<id>`), and all changes go through that tab's queue in the background. The popup no longer writes to storage itself; it sends `DISMISS_TAB` or reads results from the background. | Test with fake Chrome APIs and random storage delays: dismiss never lost in 20 runs with scans at the same moment, two tabs kept separate, iframes ignored |
| 9 | `tabs` permission removed (`<all_urls>` already gives access to page URLs). `scripting` kept because Rescan needs it. `node-fetch` removed (Node 18+ has `fetch` built in). `npm audit fix` updated `body-parser`, `path-to-regexp`, `proxy-addr` and `qs`, with no major-version changes. | `npm audit`: 0 vulnerabilities; proxy retested after the update |

Also: the proxy no longer keeps running after an uncaught exception (an unknown state), and request logs no longer include query strings.

Already done well: page text is shown with `textContent` (no HTML injection), there's no `eval`, no form values are collected, `.env` is git-ignored and not committed, the hostname comes from the real tab URL rather than the page, and only the top frame is scored.

---

## 6b. Second security review (OWASP-style, 2026-12-30)

Reviewed the whole working tree, including the Gmail feature, against the OWASP Top 10. Result: 0 Critical, 0 High, 2 Medium, 4 Low, 3 Informational. **All fixed the same day.**

| # | Severity | Finding | Fix | How it was checked |
|---|---|---|---|---|
| 1 | Medium | Login forms inside **iframes** or **Shadow DOM** were invisible, so there was no score and no warning. | `content.js` now runs in all frames (`all_frames`, `match_about_blank`). Frames report only their input fields, and the background merges them into the tab's result, scored with the **top page's** address. Inputs are found inside open and closed shadow roots (`chrome.dom.openOrClosedShadowRoot`). Submit listeners and watchers are added to each shadow root, and the focused field is found through shadow roots. | Background test: an iframe login on free hosting gives medium, an iframe that reports before the top page gives high, a payment iframe on a real shop stays low, and frames are cleared on navigation. Simulated page: a login form in a closed shadow root is found, the warning shows on focus, and submit is blocked |
| 2 | Medium | The Gmail banner could be imitated by the email's own HTML, and "Sender verified" made a fake more convincing. | No more "verified" wording. The open email's result now also shows on the **toolbar badge** and in the **popup**, and a High email triggers a **Chrome notification**. Email content can't imitate any of these. Emails whose text copies the banner ("Notify-PT: Sender verified…") get +4. Merely mentioning Notify-PT (e.g. GitHub mail about this repo) doesn't count. | Background test: badge, popup entry, a single notification, cleared when the email is closed, ignored from non-Gmail pages. Simulated Gmail: a fake green banner in the body gives medium |
| 3 | Low | A planted `Authentication-Results: mx.google.com` header lower down could be trusted. | Only the **top-most** Authentication-Results counts, because Gmail prepends its own. If that one isn't Gmail's, the authentication results are treated as unknown. | New unit test |
| 4 | Low | Brand-owned hosting (`x.blob.core.windows.net`, `*.amazonaws.com`) could count as a verified sender. | `trustedSender` excludes free hosting and generic sending hosts. | New unit test |
| 5 | Low | The proxy token was saved in `chrome.storage.sync` (synced to the Google account). | Token moved to `chrome.storage.local`. Existing tokens are migrated on update, and the old public default is dropped. | Migration test |
| 6 | Low | Prompt injection could make the AI call a High-risk site "safe". | The prompt states the rule verdict as final. The proxy drops answers that call a Medium or High site safe, legitimate or no risk. The popup labels the AI text as possibly wrong. | Filter test (6 cases) |
| 7 | Info | The proxy had no security headers or Host check. | `Host` must be `127.0.0.1`, `localhost` or `[::1]` (otherwise 421; protects against DNS rebinding). Added `nosniff`, `no-store`, a strict CSP and `no-referrer`. | Live test: wrong Host gives 421, headers present |
| 8 | Info | No automated tests, audit or secret scanning. | `.github/workflows/ci.yml` (syntax check, `npm test`, `npm ci` plus `npm audit --audit-level=high`, gitleaks secret scan) and `.github/dependabot.yml` (weekly npm, monthly Actions). | All steps run locally and pass |
| 9 | Info | The proxy log recorded visited site names. | Site names are only logged with `LOG_HOSTNAMES=1` (off by default). | Live test: site name not in log |

---

## 6c. Built-in Chrome AI (added 2026-12-30)

**Why:** with only the proxy, every user had to get their own Gemini API key and run a Node server. Chrome now ships a small AI model (Gemini Nano) that extensions can use through the Prompt API (Chrome 138+). It runs on the user's own computer: free, no key, no server, and nothing is sent online.

**What it changes:** only the AI explanation. Detection, scoring, risk level, banners and the rule-based advice are unchanged. Built-in explanations are simpler than the cloud model's and English-only (the Prompt API supports en/ja/es/de/fr, **not Thai**).

### How it works
- **AI Settings → AI source**: *Built-in Chrome AI* (default) or *AI proxy (advanced)*. The proxy URL/token fields only show for the proxy.
- The model runs in the **popup**, because the Prompt API isn't available in service workers.
- First use: clicking **Ask AI** starts a one-time download (several GB) with a progress toast. Downloads only start on a click; opening the popup never starts one.
- When the model is ready, opening the popup on a Medium/High page explains it automatically.
- The popup sends the answer to the background (`SAVE_AI_ADVICE`, popup only, max 1000 characters, same site only), so it stays when the popup reopens.
- In built-in mode the background never calls the proxy.
- **Computers that can't run it** (needs desktop Chrome, 22 GB free disk, GPU with more than 4 GB memory or 16 GB RAM + 4 cores): the settings say so, and the normal advice still shows.
- **Migration:** installs that already had *Use AI Proxy* on plus a saved token keep using the proxy until the source is changed and saved.

### Shared protections: `ai/aiSafety.js`
Used by both the popup (built-in) and `ai-proxy/server.js`, so both sources follow the same rules:
- `cleanSummary`: only hostname, level, score and up to 6 reasons; invalid hostnames rejected; `<>` and control characters stripped.
- `buildPrompt`: the risk level is given as FINAL, page data is marked as untrusted inside `<signals>`, plain English.
- `finalizeAnswer`: removes markdown, caps at 1000 characters, and replaces an answer that calls a Medium/High page safe with a "withheld" message.

### Tests
- `tests/aiSafety.test.js`: 10 tests. Total **70/70 pass**.
- Background checks: 23/23. New ones: popup can save advice; a web page can't; advice for another site isn't stored; no proxy call in built-in mode.
- Popup simulation with a fake `LanguageModel`, all as expected:
  - ready model
  - first-use download with 30% → 100% progress
  - unsupported Chrome
  - unqualified hardware
  - an injected "this site is safe" answer gets withheld
  - auto-explain on open
  - no auto-download
  - migrated proxy user still goes through the proxy
- Proxy run on a spare port with the shared file: bad token 403, invalid hostname 400, real Gemini answer 200, hostname not logged.
- **Not tested on real Gemini Nano hardware.** To check a computer, open `chrome://on-device-internals`.

## 7. Log

| Date | Change |
|---|---|
| 2026-12-30 | Changes from an earlier Claude session found uncommitted on the branch and reviewed. 30/30 tests pass. |
| 2026-12-30 | Branch moved from `main` onto `dev`. Uncommitted work kept unchanged. |
| 2026-12-30 | Created `docs/` and this work log. |
| 2026-12-30 | Security review of the whole codebase. 9 findings recorded in section 6. |
| 2026-12-30 | All 9 security findings fixed (details in section 6). 39/39 tests pass, plus the background and proxy checks. |
| 2026-12-30 | Added Gmail email checks (`gmail.js`, `rules/emailChecks.js`, section 4b). 57/57 tests pass; tested against a simulated Gmail page, not yet in real Gmail. |
| 2026-12-30 | Second security review (OWASP-style): 2 Medium, 4 Low, 3 Info findings, all fixed (section 6b). 60/60 unit tests and 19/19 background checks pass. Added GitHub CI and Dependabot. |
| 2026-12-30 | First real-Gmail test: the banner appears. Fixed a bug where a banner closed with × came back on the next Gmail page update; closed banners now stay hidden for that email, and the toolbar badge still counts it. |
| 2026-12-30 | Changed × from hiding the banner completely to shrinking it into a small tab that reopens it when clicked. |
| 2026-12-30 | Your own messages in a thread are no longer checked or given a banner. |
| 2026-12-30 | AI set up: created `ai-proxy/.env` with a random token (git-ignored). First real Gemini call returned 404 because `gemini-2.5-flash-lite` was retired; switched the default and `.env` to `gemini-3.5-flash-lite`, which answered correctly. |
| 2026-12-30 | Popup fixes: the Password Field and Sensitive Inputs cards only show Warning when the page is Medium/High (a login box on a site with no red flags is normal). "Detected Signals" says "No warning signs found" in English. **Ask AI** now scans the page first if there's no result yet (e.g. a tab opened before the extension was reloaded), and Rescan and Ask AI messages are in English. |
| 2026-12-30 | AI confirmed working in the real popup. The AI setup hint now only shows while no token is saved. The save confirmation is in English. |
| 2026-12-30 | Added built-in Chrome AI (Gemini Nano, on-device) as the default AI source, so users don't need a Gemini key or the proxy. Shared AI protections moved to `ai/aiSafety.js` for both sources. 70/70 tests and 23/23 background checks pass (section 6c). Not yet tried on real hardware. |
| 2026-12-30 | Real Chrome test: built-in AI reports **ready** on this computer. Found that switching the AI source without clicking Save still used the old source (the explanation came from the proxy). The AI source now saves as soon as it is changed. |
| 2026-12-31 | Built-in AI called a Low page "a phishing attempt". Low pages now get their own instructions ("no warning signs found, not a guarantee") and the filter works both ways: answers calling a Low page phishing/a scam are withheld, just like answers calling a risky page safe. Enable AI and AI source save themselves; the Save button (now "Save proxy settings") only shows for the proxy. 74/74 tests pass. |
| 2026-12-31 | On ransomware.live (Low: `.live` address + one mismatched link) built-in AI said the site was "flagged as risky" and "might attempt to steal your information". The Low instructions now say any listed signals are minor, and the filter also withholds softer alarming wording ("flagged as risky", "might steal", "is suspicious") on Low pages. 78/78 tests pass. |
| 2026-12-31 | Merged into `dev` (PR #2) and released to `main` (PR #3) with the MIT license and README credits. Work log tidied for public readers (local paths and backup notes removed). |
| 2026-12-31 | README updated for current features (PR #4). Fixed "Extension context invalidated" errors from scripts left in open tabs after an extension reload: `content.js` and `gmail.js` now stop quietly (PR #5). |
| 2026-12-31 | Extension renamed from "AI Blue Team Security Awareness" to **Notify-PT** (manifest, toolbar tooltip, popup, Copy Report), with a new description. Version 0.1.0 → 0.2.0. |
| 2026-12-31 | **Confirmed in real Gmail:** the banner's Technical details show the real SPF, DKIM and DMARC results (e.g. "SPF pass · DKIM pass · DMARC pass"), so reading headers via "Show original" works. |
| 2026-12-31 | Popup fully in English: Copy Report, the Dismiss message and the copy messages were still Thai. AI wording fixed: answers repeated words from the instructions ("FINAL risk level", "a few minor signals" when nothing was found). Low pages with no findings now get their own instruction, and the AI is told not to mention the instructions or the score. 79/79 tests pass. |
| 2026-12-31 | Added an **agent skill** (`skill/`): link and email checks for AI agents, using the same rules as the extension. `npm run build:skill` bundles the rules into one offline script (skills run each script on its own) plus SKILL.md and LICENSE, in `dist/notify-pt-skill.zip`. 6 new tests check that the bundle needs no other files, never goes online and matches the rules. 85/85 tests pass. |
| 2026-12-31 | Dependabot updates merged (express 5.3.0, dotenv 18, checkout v7, setup-node v7, gitleaks v3); proxy tested with each. Added `CONTRIBUTING.md` and `SECURITY.md` (private reporting through GitHub). Removed the empty `utils/logger.js` left over from the hackathon version. |
| 2026-12-31 | **Detection fix (v0.2.1):** brand names split by hyphens were missed (`net-fix-billing.com` was Low). Neighbouring hyphen-separated parts are now also joined and compared with brand names, catching `net-fix-billing` (netflix), `pay-pal-login`, `face-book-verify` and similar. Checked that ordinary hyphenated domains stay clear; known trade-off: `net-fix-it.com` now counts as a Netflix look-alike, like `netfix.com` already did. 87/87 tests pass. Applies to the extension and the agent skill. |
