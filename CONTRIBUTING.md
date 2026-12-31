# Contributing to Notify-PT

Thanks for your interest in improving Notify-PT! Bug reports, false-positive reports, new detection ideas and code are all welcome.

## Ways to help

- **Report a missed phishing page or a false alarm.** Open an issue with the address (or a description if it's sensitive), the risk level Notify-PT showed, and what you expected. False alarms on real sites matter as much as missed phishing.
- **Suggest a detection rule.** Explain the pattern and give an example of a phishing site and a legitimate site, so the rule catches one without flagging the other.
- **Send a pull request.** Fixes, tests, docs and translations of detection keywords are all useful.

**Security problems** (for example, a way for a web page to break or abuse the extension) should **not** go in a public issue. See [SECURITY.md](SECURITY.md).

## Getting started

You need Google Chrome and Node.js 18 or newer.

```bash
git clone https://github.com/amsaibah/Notify-PT.git
cd Notify-PT
npm test
```

To run the extension:

1. Open `chrome://extensions` and turn on **Developer mode**.
2. Click **Load unpacked** and select the project folder.
3. After changing code, click the reload icon (↻) on the extension card and refresh the tabs you're testing.

Optional parts:
- **AI proxy:** see `ai-proxy/.env.example`, then run `npm install` and `npm start` in `ai-proxy/`.
- **Agent skill:** run `npm run build:skill` to create `dist/notify-pt-skill.zip`.

## Project layout

| Path | What it does |
|---|---|
| `manifest.json` | Extension manifest (Manifest V3) |
| `content.js` | Runs in every page: collects signals (forms, links, wording) and shows pre-submit warnings |
| `gmail.js` | Runs in Gmail: checks open emails and shows the banner |
| `background.js` | Service worker: scores signals, badge, notifications, messaging |
| `rules/` | Detection rules, plain JavaScript with no browser APIs: `urlChecks.js`, `phishingRules.js`, `emailChecks.js` |
| `popup/` | The toolbar popup |
| `ai/` | Shared AI safety rules (`aiSafety.js`) and the proxy client |
| `ai-proxy/` | Optional local Gemini proxy (Node.js + Express) |
| `skill/`, `scripts/` | Agent skill source and its build script |
| `tests/` | Unit tests (`node --test`) |
| `docs/` | Work log and design notes |

## Guidelines

- **Add tests for detection changes.** Any change to `rules/` should come with a test in `tests/` covering a phishing case *and* a legitimate case that must stay Low.
- **Keep false alarms low.** A page should only be rated risky when there's a reason to distrust it *and* it asks for something sensitive. Common words like "security" or "urgent" are not enough on their own.
- **Keep the rules offline and browser-free.** Code in `rules/` must not use the network or browser APIs, so it runs the same in the extension, the tests and the agent skill.
- **The rules decide; AI explains.** AI output must never change or contradict the rule-based risk level. Use `ai/aiSafety.js` for anything that sends data to or shows output from a model.
- **Privacy first.** Don't send browsing data, email content or user details anywhere by default, and don't log hostnames or email addresses.
- **Minimal permissions.** Avoid adding new extension permissions unless there's no other way.
- **User-facing text is in English.** Thai (and other) phishing keywords in the detection lists are welcome.

## Pull requests

1. Fork the repo and create a branch from `dev` (for example, `fix-false-alarm-bank-login`).
2. Make your change, then run `npm test` and make sure everything passes.
3. Open a pull request into **`dev`**. Describe what changed, why, and how you tested it, including screenshots for anything visible.
4. CI runs the syntax check, tests, dependency audit and secret scan automatically.

Keep pull requests focused: one fix or feature per PR is easier to review.

## Code of conduct

Be respectful and constructive. Assume good intent, keep feedback about the work, and help newcomers. Harassment or discrimination of any kind isn't tolerated.

## License

By contributing, you agree that your contributions are licensed under the [MIT License](LICENSE).
