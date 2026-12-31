#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import readline from "node:readline";
import { handleMcpRequest } from "../src/mcp.js";
import {
  auditCryptoArtifacts,
  calculatePqcTco,
  generateCbomAndMigration,
  getSampleAudit,
  probeLiveTls,
} from "../src/pqcEngine.js";

const args = process.argv.slice(2);

function getArg(flag, fallback = null) {
  const idx = args.indexOf(flag);
  if (idx !== -1 && args[idx + 1] && !args[idx + 1].startsWith("--")) return args[idx + 1];
  return fallback;
}

function collectFiles(dirPath, limit = 40) {
  const results = [];
  const skip = new Set(["node_modules", ".git", "dist", ".next"]);
  const allowed = new Set([".js", ".mjs", ".ts", ".py", ".go", ".rs", ".sol", ".conf", ".json", ".toml", ".yml", ".yaml"]);
  function walk(dir) {
    if (results.length >= limit) return;
    for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
      if (results.length >= limit) return;
      if (skip.has(ent.name)) continue;
      const full = path.join(dir, ent.name);
      if (ent.isDirectory()) walk(full);
      else if (allowed.has(path.extname(ent.name).toLowerCase()) || ent.name.includes("ssh")) {
        results.push(full);
      }
    }
  }
  walk(dirPath);
  return results;
}

if (args.includes("--stdio")) {
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.on("line", async (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    try {
      const rpc = JSON.parse(trimmed);
      const reply = await handleMcpRequest(rpc);
      if (reply !== null) process.stdout.write(`${JSON.stringify(reply)}\n`);
    } catch (err) {
      process.stdout.write(
        `${JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: err.message } })}\n`
      );
    }
  });
} else if (args.includes("--scan")) {
  const filePath = path.resolve(getArg("--scan", "package.json"));
  const text = fs.readFileSync(filePath, "utf8");
  const res = auditCryptoArtifacts({ text, filename: path.basename(filePath), target: filePath });
  console.log(JSON.stringify(res, null, 2));
  process.exit(res.verdict === "BLOCK" ? 2 : 0);
} else if (args.includes("--cbom")) {
  const filePath = path.resolve(getArg("--cbom", "package.json"));
  const text = fs.readFileSync(filePath, "utf8");
  const res = generateCbomAndMigration({ text, target: path.basename(filePath) });
  console.log(JSON.stringify(res, null, 2));
} else if (args.includes("--scan-dir")) {
  const dirPath = path.resolve(getArg("--scan-dir", "."));
  const files = collectFiles(dirPath);
  const combined = files.map((f) => `// FILE: ${f}\n${fs.readFileSync(f, "utf8").slice(0, 8192)}`).join("\n");
  const res = auditCryptoArtifacts({ text: combined, filename: path.basename(dirPath), target: dirPath });
  console.log(JSON.stringify({ ...res, scannedFilesCount: files.length }, null, 2));
  process.exit(res.verdict === "BLOCK" ? 2 : 0);
} else if (args.includes("--probe-tls")) {
  const url = getArg("--probe-tls", "");
  const res = url ? await probeLiveTls(url) : getSampleAudit("hndl_tls13_no_mlkem");
  console.log(JSON.stringify(res, null, 2));
  process.exit(res.verdict === "BLOCK" ? 2 : 0);
} else if (args.includes("--tco")) {
  const reposCount = Number(getArg("--repos", "18"));
  console.log(JSON.stringify(calculatePqcTco({ reposCount }), null, 2));
} else {
  console.log(
    JSON.stringify(
      {
        name: "pqcguard-x402",
        usage: [
          "pqcguard-x402 --stdio",
          "pqcguard-x402 --scan ./nginx.conf",
          "pqcguard-x402 --cbom ./package.json",
          "pqcguard-x402 --scan-dir .",
          "pqcguard-x402 --probe-tls https://cloudflare.com",
          "pqcguard-x402 --tco --repos 18",
        ],
      },
      null,
      2
    )
  );
}
