// Agent skill: the built, self-contained script must give the same results as the rules
import { test, before } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync, mkdtempSync, copyFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

let script; // copy of the bundle in an empty folder, like an agent runs it

before(() => {
  execFileSync(process.execPath, ["scripts/build-skill.mjs"], { stdio: "pipe" });
  const dir = mkdtempSync(join(tmpdir(), "notify-pt-skill-"));
  script = join(dir, "check.mjs");
  copyFileSync("dist/notify-pt/scripts/notify-pt-check.mjs", script);
});

const run = (...args) => {
  try {
    return JSON.parse(execFileSync(process.execPath, [script, ...args], { encoding: "utf8" }));
  } catch (err) {
    return JSON.parse(err.stdout);
  }
};

test("bundle is self-contained and offline", () => {
  const src = readFileSync(script, "utf8");
  const imports = src.match(/^import .*$/gm) || [];
  assert.deepEqual(imports, ['import { readFileSync } from "node:fs";']);
  assert.doesNotMatch(src, /\bfetch\(|node:https?|node:net|XMLHttpRequest|process\.env/);
  assert.match(src, /MIT License/);
});

test("misspelled brand link: medium, high if it asks for a password", () => {
  const r = run("url", "paypa1.com/login");
  assert.equal(r.level, "medium");
  assert.equal(r.ifPageAsksForPassword.level, "high");
  assert.match(r.reasons[0], /misspelling/);
});

test("official brand link stays low", () => {
  const r = run("url", "https://www.paypal.com/signin");
  assert.equal(r.level, "low");
  assert.equal(r.ifPageAsksForPassword.level, "low");
});

test("invalid input gives an error, not a crash", () => {
  assert.ok(run("url", "").error);
  assert.ok(run("nonsense").error);
});

test("spoofed email with failed auth and a fake link is high", () => {
  const dir = mkdtempSync(join(tmpdir(), "notify-pt-mail-"));
  const file = join(dir, "mail.eml");
  writeFileSync(file, [
    "Authentication-Results: mx.google.com;",
    "       dkim=fail header.i=@paypal-support.xyz;",
    "       spf=fail smtp.mailfrom=paypal-support.xyz;",
    "       dmarc=fail header.from=paypal-support.xyz",
    "From: PayPal Security <alert@paypal-support.xyz>",
    "Reply-To: claims@gmail.com",
    "",
    '<a href="https://paypa1.com/verify">https://www.paypal.com/verify</a>'
  ].join("\r\n"));
  const r = run("email", file);
  assert.equal(r.level, "high");
  assert.deepEqual(r.authentication, { checkedBy: "mx.google.com", spf: "fail", dkim: "fail", dmarc: "fail" });
  assert.ok(r.reasons.some((x) => /paypa1\.com/.test(x)));
});

test("email without Gmail's auth header: authentication not judged", () => {
  const dir = mkdtempSync(join(tmpdir(), "notify-pt-mail-"));
  const file = join(dir, "mail.eml");
  writeFileSync(file, "Authentication-Results: evil.example; spf=pass dkim=pass dmarc=pass\nFrom: Friend <friend@example.org>\n\nHello");
  const r = run("email", file);
  assert.equal(r.authentication, null);
  assert.match(r.note, /not judged/);
});
