import assert from "node:assert/strict";
import http from "node:http";
import { spawnSync } from "node:child_process";
import {
  SAMPLE_CNSA20_ARTIFACT,
  SAMPLE_VULNERABLE_ARTIFACT,
  assertSafePublicUrl,
  auditCryptoArtifacts,
  calculatePqcTco,
  generateCbomAndMigration,
  isPrivateIp,
  probeLiveTls,
} from "../src/pqcEngine.js";
import { buildZipBuffer, evaluateTransferReceipt, signKitToken, verifyKitToken } from "../src/txVerifier.js";
import { routeRequest } from "../src/router.js";
import { EVM_PAYMENT_CHAINS, PAY_TO_ADDRESS, PQCGUARD_GUIDES } from "../src/config.js";

// 1. SSRF checks
assert.equal(isPrivateIp("127.0.0.1"), true);
assert.equal(isPrivateIp("169.254.169.254"), true);
assert.equal(isPrivateIp("10.0.0.5"), true);
assert.equal(isPrivateIp("8.8.8.8"), false);
assert.equal((await assertSafePublicUrl("https://127.0.0.1/")).ok, false);
assert.equal((await assertSafePublicUrl("https://localhost/")).ok, false);
assert.equal((await assertSafePublicUrl("ftp://example.com/")).ok, false);

// 2. Deterministic 10-rule PQC audit & CycloneDX 1.6 CBOM generation
const badAudit = auditCryptoArtifacts({ text: SAMPLE_VULNERABLE_ARTIFACT, filename: "nginx-auth.conf" });
assert.equal(badAudit.ok, true);
assert.equal(badAudit.verdict, "BLOCK");
assert.ok(badAudit.findings.some((f) => f.ruleId === "PQC-01"));
assert.ok(badAudit.findings.some((f) => f.ruleId === "PQC-02"));
assert.ok(badAudit.findings.some((f) => f.ruleId === "PQC-03"));
assert.ok(badAudit.findings.some((f) => f.ruleId === "PQC-04"));
assert.ok(badAudit.findings.some((f) => f.ruleId === "PQC-05"));

const goodAudit = auditCryptoArtifacts({ text: SAMPLE_CNSA20_ARTIFACT, filename: "cnsa20.conf" });
assert.equal(goodAudit.ok, true);
assert.equal(goodAudit.verdict, "PASS");
assert.equal(goodAudit.hybridPqcReady, true);

const cbomRes = generateCbomAndMigration({ text: SAMPLE_VULNERABLE_ARTIFACT, domain: "api.acme.dev" });
assert.equal(cbomRes.cbom.bomFormat, "CycloneDX");
assert.equal(cbomRes.cbom.specVersion, "1.6");
assert.ok(cbomRes.cbom.components.length >= 4);
assert.ok(cbomRes.patches.nginxPatch.includes("X25519MLKEM768"));
assert.ok(cbomRes.patches.opensshPatch.includes("mlkem768x25519-sha256"));

// 3. Live TLS hybrid probe (mocked DNS + TLS socket)
const mockDns = async () => [{ address: "104.16.132.229", family: 4 }];
const mockTlsClassical = async () => ({
  protocol: "TLSv1.3",
  cipher: { name: "TLS_AES_256_GCM_SHA384" },
  ephemeralKeyInfo: { type: "X25519", name: "X25519", size: 253 },
  certValidTo: new Date(Date.now() + 180 * 86400000).toISOString(),
  certBits: 2048,
});
const tlsFail = await probeLiveTls("https://example.com", { dnsLookupFn: mockDns, tlsConnectFn: mockTlsClassical });
assert.equal(tlsFail.ok, true);
assert.equal(tlsFail.hybridPqcNegotiated, false);
assert.equal(tlsFail.verdict, "BLOCK");

const mockTlsHybrid = async () => ({
  protocol: "TLSv1.3",
  cipher: { name: "TLS_AES_256_GCM_SHA384" },
  ephemeralKeyInfo: { type: "MLKEM", name: "X25519MLKEM768", size: 768 },
  certValidTo: new Date(Date.now() + 30 * 86400000).toISOString(),
  certBits: 256,
});
const tlsPass = await probeLiveTls("https://cloudflare.com", { dnsLookupFn: mockDns, tlsConnectFn: mockTlsHybrid });
assert.equal(tlsPass.ok, true);
assert.equal(tlsPass.hybridPqcNegotiated, true);
assert.equal(tlsPass.verdict, "PASS");

// 4. TCO, ZIP, HMAC & 5-chain receipt check
const tco = calculatePqcTco({ reposCount: 18, endpointsCount: 25, vendorMonthlyUsd: 3500 });
assert.ok(tco.netYear1SavingsUsd > 40000);

const zip = buildZipBuffer();
assert.equal(zip.readUInt32LE(0), 0x04034b50);
const token = signKitToken({ txHash: "0x" + "b".repeat(64), chain: "base", symbol: "USDC", amountUsd: 19 });
assert.equal(verifyKitToken(token).valid, true);

const paddedTo = `0x000000000000000000000000${PAY_TO_ADDRESS.slice(2).toLowerCase()}`;
const mockReceipt = {
  status: "0x1",
  logs: [
    {
      address: EVM_PAYMENT_CHAINS.optimism.tokens.USDT,
      topics: ["0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef", paddedTo, paddedTo],
      data: "0x" + (19000000).toString(16),
    },
  ],
};
assert.equal(evaluateTransferReceipt(mockReceipt, EVM_PAYMENT_CHAINS.optimism, 19).verified, true);

// 5. HTTP router + 402-first + MCP + stdio CLI
const server = http.createServer((req, res) =>
  routeRequest(req, res, { dnsLookupFn: mockDns, tlsConnectFn: mockTlsHybrid })
);
await new Promise((r) => server.listen(0, "127.0.0.1", r));
const port = server.address().port;

const homeRes = await fetch(`http://127.0.0.1:${port}/`);
assert.equal(homeRes.status, 200);
const homeHtml = await homeRes.text();
assert.ok(homeHtml.includes("dashboard.psyverse.fun/tracker.js"));

for (const route of ["/api/pqc/audit", "/api/pqc/cbom", "/api/pqc/tco"]) {
  const r402 = await fetch(`http://127.0.0.1:${port}${route}`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({}),
  });
  assert.equal(r402.status, 402);
  assert.ok(r402.headers.get("payment-required"));
}
const fix402 = await fetch(`http://127.0.0.1:${port}/api/pqc/fixtures`);
assert.equal(fix402.status, 402);

const guideRes = await fetch(`http://127.0.0.1:${port}/guides/${PQCGUARD_GUIDES[0].slug}`);
assert.equal(guideRes.status, 200);

const mcpRes = await fetch(`http://127.0.0.1:${port}/mcp`, {
  method: "POST",
  headers: { "content-type": "application/json" },
  body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
});
assert.equal(mcpRes.status, 200);
const mcpJson = await mcpRes.json();
assert.equal(mcpJson.result.tools.length, 4);
assert.ok(mcpJson.result.tools.every((t) => t.annotations?.readOnlyHint === true));

server.close();

// 6. CLI stdio roundtrip
const cliOut = spawnSync("node", ["bin/cli.mjs", "--stdio"], {
  input: JSON.stringify({ jsonrpc: "2.0", id: 9, method: "tools/call", params: { name: "get_pqcguard_health", arguments: {} } }) + "\n",
  encoding: "utf8",
});
assert.equal(cliOut.status, 0);
assert.ok(cliOut.stdout.includes("PQCGuard x402"));

console.log("PQCGuard x402 verify.mjs: ALL TESTS PASSED");
