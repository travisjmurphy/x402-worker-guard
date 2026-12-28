#!/usr/bin/env node
// Syntax check every JS file, confirm zero runtime dependencies,
// confirm ESM package metadata, and enforce workerd-purity on src/.

import { readdirSync, readFileSync, statSync } from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const files = [];

function walk(dir) {
  for (const name of readdirSync(dir)) {
    const p = path.join(dir, name);
    if (statSync(p).isDirectory()) {
      if (name !== ".git" && name !== "node_modules") walk(p);
    } else if (name.endsWith(".js")) {
      files.push(p);
    }
  }
}

walk(root);

let failures = 0;

// 1. Syntax check all JS files
for (const f of files) {
  const res = spawnSync(process.execPath, ["--check", f], { encoding: "utf8" });
  if (res.status !== 0) {
    failures++;
    console.error(`syntax error in ${path.relative(root, f)}:\n${res.stderr}`);
  }
}

// 2. Package metadata & zero runtime dependencies
const pkg = JSON.parse(readFileSync(path.join(root, "package.json"), "utf8"));
if (pkg.dependencies && Object.keys(pkg.dependencies).length > 0) {
  failures++;
  console.error("runtime dependencies present in package.json");
}
if (pkg.type !== "module") {
  failures++;
  console.error('package.json "type" must be "module"');
}

// 3. workerd-purity check on src/: no node:* imports, no Buffer, no process.*
const srcDir = path.join(root, "src");
const srcFiles = files.filter((f) => f.startsWith(srcDir + path.sep));
const forbiddenPatterns = [
  { id: "node-import", re: /["']node:[a-z0-9_/-]+["']/i },
  { id: "node-buffer", re: /\bBuffer\b/ },
  { id: "node-process", re: /\bprocess\./ },
  { id: "commonjs-require", re: /\brequire\s*\(/ },
];

for (const f of srcFiles) {
  const lines = readFileSync(f, "utf8").split("\n");
  lines.forEach((line, idx) => {
    const trimmed = line.trim();
    if (trimmed.startsWith("//") || trimmed.startsWith("*")) return;
    for (const rule of forbiddenPatterns) {
      if (rule.re.test(line)) {
        failures++;
        console.error(`workerd-purity violation (${rule.id}) at ${path.relative(root, f)}:${idx + 1}`);
      }
    }
  });
}

if (failures > 0) {
  console.error(`check: FAIL (${failures} issue${failures === 1 ? "" : "s"})`);
  process.exit(1);
}

console.log(`check: PASS (${files.length} JS files, ${srcFiles.length} workerd-pure src files, 0 runtime dependencies)`);
