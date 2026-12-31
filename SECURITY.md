# Security Policy

Notify-PT is a security tool, so security problems in it are taken seriously. Thank you for helping keep its users safe.

## Supported versions

Only the latest release, on the `main` branch, receives security fixes.

| Version | Supported |
|---|---|
| 0.2.x | ✅ |
| older | ❌ |

## Reporting a vulnerability

**Please don't report security problems in public issues, discussions or pull requests.**

Report them privately through GitHub instead:

1. Go to the repository's **Security** tab.
2. Click **Report a vulnerability**.
3. Describe the problem, the affected component, the steps to reproduce it, and its impact. A proof of concept helps if you have one.

You can expect:
- a reply within **7 days**
- updates while the problem is investigated and fixed
- credit in the fix's release notes, if you'd like, once it's resolved

Please give a reasonable amount of time to fix the issue before sharing details publicly.

## What counts as a security problem

Examples:
- A web page or email that can **read data from, control, or crash** the extension, or send it fake messages
- A way to make Notify-PT show a **fake "safe" result**: for example, spoofing its Gmail banner, or forging authentication results it trusts
- Prompt injection that makes the AI explanation **contradict the risk level** despite the safety filter
- Ways to bypass the **AI proxy's protections**: token check, origin check, size and rate limits
- Leaking browsing data, email content, API keys or tokens
- The agent skill script reading or sending data it shouldn't

**Not** security problems, so please open a normal issue for these:
- A phishing site that Notify-PT doesn't catch, or a legitimate site it flags. These are detection-accuracy issues.
- Problems that need someone to already have full control of your computer or browser profile

## Scope

| Component | Location |
|---|---|
| Chrome extension | `manifest.json`, `background.js`, `content.js`, `gmail.js`, `popup/`, `rules/`, `ai/` |
| Optional AI proxy | `ai-proxy/` |
| Agent skill | `skill/`, `scripts/build-skill.mjs` |

## Security design, in brief

- Detection runs locally. Browsing data isn't sent anywhere unless the user turns on the optional AI proxy.
- The built-in Chrome AI runs on the user's device. The rule-based risk level always decides, and AI answers that contradict it are withheld.
- The extension only accepts messages from its own popup and its content scripts.
- The AI proxy:
  - listens only on localhost
  - requires a secret token
  - accepts requests only from extensions
  - checks the Host header
  - limits request size and rate
- CI runs a dependency audit and a secret scan on every change, and Dependabot keeps dependencies up to date.
