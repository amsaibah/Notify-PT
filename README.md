# Notify-PT 🛡️

**🏆 1st Place — BU Cyber Fortress Challenge**

An AI-based cybersecurity browser extension that performs real-time risk analysis of web pages to detect and prevent phishing attempts before users submit their credentials.

## Overview

Notify-PT analyzes web pages and Gmail messages as you browse. It checks the address, the page and what the page asks for, then flags phishing before you hand over your password or other sensitive details. Detection runs locally in your browser with clear, rule-based reasons. Optional AI explanations describe the risk in plain English.

## Features

- **Look-alike domain detection.** Catches misspellings (`paypa1.com`), look-alike characters (punycode), brand names on someone else's domain (`paypal-secure-login.xyz`), `@` tricks, IP addresses, link shorteners, risky domain endings and phishing pages on free hosting.
- **Fewer false alarms.** A page is only marked risky when there's a reason to distrust it *and* it asks for secrets. A normal login page on a real site stays Low.
- **Login forms everywhere.** Finds password and sensitive fields, including disguised ones and those inside iframes or shadow DOM.
- **Warnings before you submit.** Alerts you when you focus or submit a password field on a risky page.
- **Gmail email checks.** A banner on each email shows:
  - SPF, DKIM and DMARC results
  - a display name that doesn't match the sender's domain
  - free-mail accounts pretending to be brands
  - Reply-To and Return-Path mismatches
  - suspicious links
  - fake "verified" banners
- **AI explanations (optional):**
  - **Built-in Chrome AI** (default): runs on your device with Gemini Nano. Free, no API key, nothing sent online.
  - **AI proxy** (advanced): your own Gemini API key through a small local server in `ai-proxy/`.
  - **Safety rules for both:** the rule-based risk level always decides. AI answers that contradict it are withheld.
- **Privacy and security.** No browsing data leaves your computer unless you turn on the AI proxy. Built with minimal permissions, strict message checks and a locked-down proxy.

## Tech Stack

- JavaScript (ES modules), Chrome Extension APIs (Manifest V3)
- Chrome Prompt API (built-in Gemini Nano) for on-device AI explanations
- Optional Node.js + Express proxy for Gemini
- Node's built-in test runner, plus GitHub Actions CI and Dependabot

## How It Works

1. A content script collects signals from each page (address, forms, links, wording) and sends them to the background service worker.
2. The background scores them. Risk needs both a reason to distrust the site and a request for secrets. Medium starts at 3 points and High at 7.
3. The toolbar badge shows the level. The popup lists the reasons and the recommended actions.
4. On a risky page, Notify-PT warns you before you type or submit a password.
5. In Gmail, it reads each open email's authentication results (from "Show original") and links, then shows a banner with what it found.
6. If AI is on, the popup asks Chrome's built-in model, or your proxy, to explain the result in plain English.

## Installation (Developer Mode)

1. Clone this repository:
```bash
   git clone https://github.com/amsaibah/Notify-PT.git
```
2. Open Chrome and go to `chrome://extensions/`
3. Enable **Developer mode** (toggle in the top-right corner)
4. Click **Load unpacked** and select the cloned project folder
5. The extension icon should now appear in your browser toolbar

**AI explanations (optional):** open the popup, then **AI Settings**.
- **Built-in Chrome AI** needs desktop Chrome 138 or newer, about 22 GB of free disk space, and either a GPU with more than 4 GB of memory or 16 GB of RAM with 4+ CPU cores. The first **Ask AI** downloads the model once.
- To use your own Gemini key instead, see `ai-proxy/.env.example`: copy it to `.env`, add your key and a random token, run `npm install` and `npm start` in `ai-proxy/`, then choose **AI proxy** and paste the token in the popup.

## Development

```bash
npm test   # runs the unit tests in tests/
```

Change history and design notes: [docs/accuracy-improvements.md](docs/accuracy-improvements.md).

Contributions are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md). To report a security problem privately, see [SECURITY.md](SECURITY.md).

## Agent skill

Notify-PT's link and email checks are also available as an agent skill for AI agents like Claude Code, Codex and Cursor. The agent runs the checks offline and explains the result in plain English.

```bash
npm run build:skill   # creates dist/notify-pt-skill.zip (SKILL.md, one self-contained script, LICENSE)
```

- Source: `skill/SKILL.md` (the agent's instructions) and `skill/check.src.mjs` (the check script)
- The build bundles `rules/` into one script, because skills run each script on its own
- Try it directly: `node skill/check.src.mjs url paypa1.com` or `node skill/check.src.mjs email message.eml`

## Credits

Notify-PT began as a team project for the **BU Cyber Fortress Challenge**, where it placed 1st. The original version was built by:

- Fatematus Shaheba
- Worakamon Srireangmas
- Areeya Buranthai
- Phatchara Thaiyanant

Since the competition, the project has been maintained and largely rewritten by **Fatematus Shaheba**. That work includes the detection engine (URL and page checks, scoring), Gmail email checks, built-in Chrome AI explanations, the agent skill, security hardening, tests and CI. Parts of the original popup and AI-proxy code are still in use.

## License

Released under the [MIT License](LICENSE).
