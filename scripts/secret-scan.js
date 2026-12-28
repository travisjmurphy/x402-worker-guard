#!/usr/bin/env node
// Fail if any repository file looks like it contains a real secret, private key,
// API token, or retired payout wallet.

import { readdirSync, readFileSync, statSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const SKIP_DIRS = new Set([".git", "node_modules"]);
const SKIP_FILES = new Set(["scripts/secret-scan.js"]);

const patterns = [
  { id: "pem-private-key", re: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\r\n]+[A-Za-z0-9+/=]{20,}/ },
  { id: "github-pat", re: /\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/ },
  { id: "aws-access-key", re: /\bAKIA[0-9A-Z]{16}\b/ },
  { id: "stripe-key", re: /\b[sr]k_(live|test)_[A-Za-z0-9]{16,}\b/ },
  { id: "openai-key", re: /\bsk-(proj-)?[A-Za-z0-9]{32,}\b/ },
  { id: "cdp-org-key", re: /organizations\/[0-9a-f-]{36}\/apiKeys\/[0-9a-f-]{36}/i },
  { id: "apify-token", re: /\bapify_api_[A-Za-z0-9]{20,}\b/ },
  { id: "cloudflare-token", re: /\bCLOUDFLARE_API_TOKEN\s*=\s*["']?[A-Za-z0-9_-]{20,}/ },
  { id: "retired-wallet", re: new RegExp("0x[0-9a-fA-F]{36}" + ["A8", "aD"].join("") + "\b", "i") },
];

// 64-hex string near a private-key variable name
const privHexLine = /(?:private[_-]?key|secret[_-]?key|seed|mnemonic)\s*[:=]\s*["']?(?:0x)?[0-9a-fA-F]{64}\b/i;

const findings = [];
let filesChecked = 0;

function walk(dir) {
  for (const name of readdirSync(dir)) {
    const full = path.join(dir, name);
    const st = statSync(full);
    if (st.isDirectory()) {
      if (!SKIP_DIRS.has(name)) walk(full);
      continue;
    }
    const rel = path.relative(root, full).replace(/\\/g, "/");
    if (SKIP_FILES.has(rel)) continue;
    filesChecked++;
    const text = readFileSync(full, "utf8");
    for (const p of patterns) {
      if (p.re.test(text)) {
        findings.push(`${rel}: ${p.id}`);
      }
    }
    const lines = text.split("\n");
    lines.forEach((line, idx) => {
      if (privHexLine.test(line)) {
        findings.push(`${rel}:${idx + 1}: hex-private-key`);
      }
    });
  }
}

walk(root);

if (findings.length > 0) {
  console.error("secret-scan: FAIL\n" + findings.join("\n"));
  process.exit(1);
}

console.log(`secret-scan: PASS (${filesChecked} files checked, 0 findings)`);
