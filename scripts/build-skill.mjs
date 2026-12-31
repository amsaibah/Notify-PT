// Builds the Notify-PT agent skill into dist/notify-pt/ and dist/notify-pt-skill.zip.
//
// Agent skills run each script on its own (copied to a temporary file), so the rules in
// rules/ and the CLI in skill/check.src.mjs are bundled into ONE self-contained file:
//   dist/notify-pt/SKILL.md
//   dist/notify-pt/scripts/notify-pt-check.mjs
//   dist/notify-pt/LICENSE
//
// Run: npm run build:skill
import { readFileSync, writeFileSync, mkdirSync, rmSync } from "node:fs";
import { deflateRawSync } from "node:zlib";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const OUT = join(ROOT, "dist", "notify-pt");
const read = (p) => readFileSync(join(ROOT, p), "utf8").replace(/\r\n/g, "\n");
const version = JSON.parse(read("manifest.json")).version;

// Remove import statements and export keywords; drop full-line and block comments
// (only at line starts, so "//" inside strings such as URLs is never touched).
function strip(src, { keepComments = false } = {}) {
  let s = src
    .replace(/^import\s[\s\S]*?\sfrom\s+["'][^"']+["'];?[ \t]*$/gm, "")
    .replace(/^export\s+(?=(const|let|function|class|async)\b)/gm, "");
  if (!keepComments) {
    s = s.replace(/^[ \t]*\/\*[\s\S]*?\*\/[ \t]*$/gm, "").replace(/^[ \t]*\/\/.*$/gm, "");
  }
  return s.replace(/\n{3,}/g, "\n\n").trim();
}

const RULES = ["rules/urlChecks.js", "rules/phishingRules.js", "rules/emailChecks.js"];
const cli = read("skill/check.src.mjs");
const cliImports = cli.match(/^import\s.*["']node:[^"']+["'];$/gm) || [];

const header = `// Notify-PT phishing check v${version} (agent skill script, generated: do not edit).
// Usage: node notify-pt-check.mjs url <url> | email <file|->
// Checks links and emails offline with Notify-PT's rules and prints JSON.
//
// MIT License. Copyright (c) 2026 Fatematus Shaheba and Notify-PT contributors.
// Permission is granted under the MIT License; see the LICENSE file in this skill.
`;

const bundle = [
  header,
  cliImports.join("\n"),
  ...RULES.map((f) => `// ----- ${f} -----\n${strip(read(f))}`),
  `// ----- CLI -----\n${strip(cli)}`,
  ""
].join("\n\n");

rmSync(join(ROOT, "dist"), { recursive: true, force: true });
mkdirSync(join(OUT, "scripts"), { recursive: true });
const files = {
  "SKILL.md": read("skill/SKILL.md").replace(/^version: .*$/m, `version: ${version}`),
  "scripts/notify-pt-check.mjs": bundle,
  "LICENSE": read("LICENSE")
};
for (const [name, text] of Object.entries(files)) writeFileSync(join(OUT, name), text);

// ----- Minimal ZIP writer (deflate), so no zip tool is needed -----
const CRC = new Int32Array(256).map((_, n) => {
  let c = n;
  for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  return c;
});
const crc32 = (buf) => {
  let c = -1;
  for (const b of buf) c = CRC[(c ^ b) & 0xff] ^ (c >>> 8);
  return (c ^ -1) >>> 0;
};
const chunks = [];
const central = [];
let offset = 0;
for (const [name, text] of Object.entries(files)) {
  const path = Buffer.from(`notify-pt/${name}`);
  const data = Buffer.from(text);
  const packed = deflateRawSync(data);
  const crc = crc32(data);
  const local = Buffer.alloc(30);
  local.writeUInt32LE(0x04034b50, 0); local.writeUInt16LE(20, 4); local.writeUInt16LE(0x0800, 6);
  local.writeUInt16LE(8, 8); local.writeUInt32LE(0, 10); local.writeUInt32LE(crc, 14);
  local.writeUInt32LE(packed.length, 18); local.writeUInt32LE(data.length, 22); local.writeUInt16LE(path.length, 26);
  const cen = Buffer.alloc(46);
  cen.writeUInt32LE(0x02014b50, 0); cen.writeUInt16LE(20, 4); cen.writeUInt16LE(20, 6); cen.writeUInt16LE(0x0800, 8);
  cen.writeUInt16LE(8, 10); cen.writeUInt32LE(0, 12); cen.writeUInt32LE(crc, 16); cen.writeUInt32LE(packed.length, 20);
  cen.writeUInt32LE(data.length, 24); cen.writeUInt16LE(path.length, 28); cen.writeUInt32LE(offset, 42);
  chunks.push(local, path, packed);
  central.push(cen, path);
  offset += local.length + path.length + packed.length;
}
const cenBuf = Buffer.concat(central);
const end = Buffer.alloc(22);
end.writeUInt32LE(0x06054b50, 0); end.writeUInt16LE(Object.keys(files).length, 8);
end.writeUInt16LE(Object.keys(files).length, 10); end.writeUInt32LE(cenBuf.length, 12); end.writeUInt32LE(offset, 16);
writeFileSync(join(ROOT, "dist", "notify-pt-skill.zip"), Buffer.concat([...chunks, cenBuf, end]));

console.log(`Built dist/notify-pt-skill.zip (v${version}): script ${(Buffer.byteLength(bundle) / 1024).toFixed(1)} KB`);
