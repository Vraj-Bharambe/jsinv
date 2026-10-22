// tests/parse-check.mjs - does every JavaScript file in the extension parse?
//
// Lives here rather than inline in check.sh / check.ps1 so both runners call the
// same thing. Embedding this as a shell here-string meant two copies to quote
// correctly, and the PowerShell one was where a quoting bug slipped in.
//
//   node tests/parse-check.mjs

import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

// vm.SourceTextModule needs --experimental-vm-modules. Re-exec ourselves with it
// rather than making every caller remember the flag.
if (typeof vm.SourceTextModule !== "function") {
  const r = spawnSync(process.execPath,
    ["--experimental-vm-modules", "--no-warnings", fileURLToPath(import.meta.url)],
    { stdio: "inherit" });
  process.exit(r.status === null ? 1 : r.status);
}

const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

const files = [
  ...fs.readdirSync(path.join(REPO, "jsinv-ext"))
    .filter((f) => f.endsWith(".js"))
    .map((f) => path.join("jsinv-ext", f)),
  "jsinv-collect.js",
  "tests/e2e.mjs",
];

let bad = 0;
for (const rel of files) {
  const full = path.join(REPO, rel);
  if (!fs.existsSync(full)) {
    console.error(`missing  ${rel}`);
    bad++;
    continue;
  }
  const src = fs.readFileSync(full, "utf8");
  try {
    // SourceTextModule parses without executing, which is what we want: these
    // files reference browser globals that do not exist in node.
    new vm.SourceTextModule(src, { identifier: rel });
  } catch (e) {
    console.error(`FAIL     ${rel}: ${e.message}`);
    bad++;
  }
}

if (bad) {
  console.error(`\n${bad} file(s) failed to parse`);
  process.exit(1);
}
console.log(`${files.length} javascript files parse`);
