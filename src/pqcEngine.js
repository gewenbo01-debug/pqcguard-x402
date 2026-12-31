import dns from "node:dns/promises";
import net from "node:net";
import tls from "node:tls";
import { CANONICAL_URL } from "./config.js";

export const SAMPLE_VULNERABLE_ARTIFACT = `# Legacy production edge + auth snippet (vulnerable to HNDL & NIST IR 8547 deprecation)
server {
  listen 443 ssl;
  ssl_protocols TLSv1.2 TLSv1.3;
  ssl_ecdh_curve prime256v1;
  ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256:DES-CBC3-SHA;
}

# OpenSSH daemon config
KexAlgorithms curve25519-sha256,diffie-hellman-group14-sha1
PubkeyAcceptedAlgorithms +ssh-rsa

// Node.js legacy token & hash helpers
const token = jwt.sign(payload, rsaPrivateKey, { algorithm: "RS256" });
const digest = crypto.createHash("md5").update(sessionId).digest("hex");
const cipher = crypto.createCipheriv("aes-128-ecb", key, null);
`;

export const SAMPLE_CNSA20_ARTIFACT = `# NIST IR 8547 / CNSA 2.0 Hybrid Post-Quantum Baseline
server {
  listen 443 ssl;
  ssl_protocols TLSv1.3;
  ssl_ecdh_curve X25519MLKEM768:X25519;
  # ACME 47-day automated cert rotation + OCSP stapling
  ssl_certificate /etc/letsencrypt/live/api.example.com/fullchain.pem;
}

# OpenSSH 10.0 hybrid key exchange
KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512
PubkeyAcceptedAlgorithms ssh-ed25519

// Agile crypto provider with CycloneDX CBOM tracking & key ID rotation
const signer = cryptoProvider.resolve("ML-DSA-65", { kid: process.env.SIGNING_KID });
const digest = crypto.createHash("sha384").update(sessionId).digest("hex");
`;

const SAMPLE_SCENARIOS_DATA = {
  legacy_tls_rsa_jwt: {
    filename: "nginx-auth-legacy.conf",
    text: SAMPLE_VULNERABLE_ARTIFACT,
  },
  ssh_and_ecrecover_mix: {
    filename: "sshd-and-vault.sol",
    text: `KexAlgorithms diffie-hellman-group14-sha1
HostKeyAlgorithms ssh-rsa
function verifySigner(bytes32 h, uint8 v, bytes32 r, bytes32 s) external pure returns (address) {
  return ecrecover(h, v, r, s);
}
const iv = Buffer.alloc(16, 0);
const nonce = Math.random().toString(36).slice(2);`,
  },
  hndl_tls13_no_mlkem: {
    filename: "nginx-tls13-classical.conf",
    text: `server {
  listen 443 ssl;
  ssl_protocols TLSv1.3;
  ssl_ecdh_curve X25519:prime256v1;
}
// CycloneDX CBOM tracked via cryptoProperties`,
  },
  cnsa20_hybrid_compliant: {
    filename: "nginx-cnsa20-hybrid.conf",
    text: `${SAMPLE_CNSA20_ARTIFACT}\n// CBOM: CycloneDX 1.6 cryptoProperties verified`,
  },
};

export function isPrivateIp(ip) {
  if (!ip) return true;
  const clean = String(ip).trim().toLowerCase().replace(/^\[|\]$/g, "");
  if (clean === "::1" || clean === "::" || clean.startsWith("fe80:") || clean.startsWith("fc") || clean.startsWith("fd")) {
    return true;
  }
  if (clean.startsWith("::ffff:")) {
    return isPrivateIp(clean.slice(7));
  }
  if (net.isIPv4(clean)) {
    const parts = clean.split(".").map((n) => Number(n));
    const [a, b] = parts;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a >= 224) return true;
    return false;
  }
  return net.isIP(clean) === 0;
}

export async function assertSafePublicUrl(rawUrl, { dnsLookupFn = dns.lookup } = {}) {
  let parsed;
  try {
    parsed = new URL(String(rawUrl || "").trim());
  } catch {
    return { ok: false, error: "Invalid URL format" };
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    return { ok: false, error: "Only http/https public URLs are allowed" };
  }
  const host = parsed.hostname.toLowerCase();
  if (!host || host === "localhost" || host.endsWith(".local") || host.endsWith(".internal")) {
    return { ok: false, error: "Private or local hostnames are blocked by SSRF guard" };
  }
  if (net.isIP(host)) {
    if (isPrivateIp(host)) return { ok: false, error: "Private IP targets are blocked by SSRF guard" };
    return { ok: true, url: parsed, resolvedIps: [host] };
  }
  let records = [];
  try {
    records = await dnsLookupFn(host, { all: true });
  } catch (err) {
    return { ok: false, error: `DNS lookup failed: ${err.message}` };
  }
  if (!Array.isArray(records) || records.length === 0) {
    return { ok: false, error: "No DNS A/AAAA records found" };
  }
  for (const r of records) {
    if (isPrivateIp(r.address)) {
      return { ok: false, error: `Resolved IP ${r.address} is private and blocked by SSRF guard` };
    }
  }
  return { ok: true, url: parsed, resolvedIps: records.map((r) => r.address) };
}

const RULES = [
  {
    ruleId: "PQC-01",
    severity: "CRITICAL",
    weight: 22,
    nistRef: "NIST SP 800-131A Rev 3 (Immediate Disallowance)",
    title: "Broken / Disallowed Symmetric or Hash Primitives (MD5, SHA-1, 3DES, RC4, ECB)",
    detect: (t) => /\b(md5|sha-?1|3des|des-cbc3|rc4|aes-\d+-ecb|pkcs1v15)\b/i.test(t),
    fix: "Replace MD5/SHA-1 with SHA-256/SHA-384/SHA3-256 and replace ECB/3DES with AES-256-GCM or ChaCha20-Poly1305.",
  },
  {
    ruleId: "PQC-02",
    severity: "HIGH",
    weight: 16,
    nistRef: "NIST IR 8547 / CNSA 2.0 (2030/2035 Asymmetric Cutoffs)",
    title: "Quantum-Vulnerable Classical Asymmetric Keys (RSA-1024/2048, DH, ECDSA P-256, Ed25519)",
    detect: (t) =>
      /\b(rsa[-_ ]?(?:1024|2048|3072|4096)|prime256v1|secp256r1|secp256k1|ecdsa|ed25519|dh[-_ ]?1024|diffie-hellman)\b/i.test(t) &&
      !/\b(ml-?kem|mlkem768|ml-?dsa|slh-?dsa|sntrup761)\b/i.test(t),
    fix: "Inventory classical asymmetric keys and schedule hybrid ML-KEM-768 (FIPS 203) + ML-DSA-65 (FIPS 204) migration.",
  },
  {
    ruleId: "PQC-03",
    severity: "HIGH",
    weight: 16,
    nistRef: "NIST IR 8547 / HNDL Mitigation (FIPS 203)",
    title: "Harvest-Now-Decrypt-Later TLS Exposure (TLS 1.2 Enabled or Missing X25519MLKEM768)",
    detect: (t) =>
      (/\bTLSv1(?:\.0|\.1|\.2)?\b/i.test(t) || /\bssl_ecdh_curve\b/i.test(t) || /\bssl_ciphers\b/i.test(t)) &&
      !/\b(x25519mlkem768|ml-?kem-?768|kyber)\b/i.test(t),
    fix: "Enforce TLSv1.3 minimum and configure OpenSSL 3.5+ `ssl_ecdh_curve X25519MLKEM768:X25519;`.",
  },
  {
    ruleId: "PQC-04",
    severity: "HIGH",
    weight: 12,
    nistRef: "JOSE / FIPS 204 Agility",
    title: "Non-Agile JWT/JOSE Signing Algorithm (RS256/PS256/ES256/EdDSA Without Key Rotation ID)",
    detect: (t) => /\b(RS256|RS384|RS512|PS256|ES256|ES384|EdDSA)\b/.test(t) && !/\bkid\b/i.test(t),
    fix: "Require explicit `kid` key rotation headers and abstract JWT signing behind a crypto-agility provider for ML-DSA cutover.",
  },
  {
    ruleId: "PQC-05",
    severity: "HIGH",
    weight: 14,
    nistRef: "OpenSSH 9.9+/10.0 Hybrid KEX",
    title: "Legacy OpenSSH KEX or Weak Host Keys (ssh-rsa / group14-sha1 / Missing mlkem768x25519)",
    detect: (t) =>
      (/\b(ssh-rsa|ssh-dss|diffie-hellman-group14-sha1|ecdsa-sha2-nistp)\b/i.test(t) ||
        /\bKexAlgorithms\b/i.test(t)) &&
      !/\b(mlkem768x25519-sha256|sntrup761x25519-sha512)\b/i.test(t),
    fix: "Set `KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512` and drop `ssh-rsa`/`group14-sha1`.",
  },
  {
    ruleId: "PQC-06",
    severity: "CRITICAL",
    weight: 20,
    nistRef: "CWE-321 / CWE-338 Key & Entropy Hygiene",
    title: "Hardcoded PEM Private Key, Zeroed Static IV, or Non-CSPRNG Math.random()",
    detect: (t) =>
      /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/.test(t) ||
      /\bBuffer\.alloc\(\s*16\s*,\s*0\s*\)/.test(t) ||
      /\bMath\.random\s*\(/.test(t),
    fix: "Remove inline private keys immediately, replace Math.random() with crypto.randomBytes(), and generate fresh per-message IVs.",
  },
  {
    ruleId: "PQC-07",
    severity: "MEDIUM",
    weight: 10,
    nistRef: "EVM Account Abstraction / ERC-1271",
    title: "Rigid On-Chain secp256k1 ecrecover Without ERC-1271 / EIP-7702 Upgrade Hook",
    detect: (t) => /\becrecover\s*\(/.test(t) && !/\b(isValidSignature|ERC1271|7702|4337)\b/i.test(t),
    fix: "Wrap contract signature checks with ERC-1271 `isValidSignature` so accounts can migrate to PQ verifiers.",
  },
  {
    ruleId: "PQC-08",
    severity: "MEDIUM",
    weight: 10,
    nistRef: "CycloneDX 1.6 CBOM & Dependency Hygiene",
    title: "Legacy Crypto Packages (node-forge, crypto-js, openssl <3.5) or Missing CBOM Reference",
    detect: (t) => /\b(node-forge|crypto-js|pkcs11js|openssl\s*1\.[01])\b/i.test(t),
    fix: "Migrate from legacy JS crypto libraries to native Node WebCrypto/OpenSSL 3.5+ and emit a CycloneDX 1.6 CBOM in CI.",
  },
  {
    ruleId: "PQC-09",
    severity: "MEDIUM",
    weight: 8,
    nistRef: "CA/Browser Forum 47-Day Cert Lifecycle",
    title: "Missing Automated Short-Lived ACME Rotation for Larger PQ Certificate Chains",
    detect: (t) =>
      /\bssl_certificate\b/i.test(t) &&
      !/\b(acme|certbot|47-day|47d|stapling)\b/i.test(t),
    fix: "Automate ACME renewal with <=47-day validity and test reverse-proxy buffer sizing for ML-DSA certificate chains.",
  },
  {
    ruleId: "PQC-10",
    severity: "LOW",
    weight: 6,
    nistRef: "NIST NCCoE Crypto-Agility Pattern",
    title: "Direct Algorithm Literal Coupling Without Crypto-Agility Provider Abstraction",
    detect: (t) =>
      /\bcreate(?:Sign|Verify|Cipheriv|Decipheriv)\s*\(\s*["'][^"']+["']/.test(t) &&
      !/\b(cryptoProvider|algorithmRegistry|config\.alg)\b/i.test(t),
    fix: "Centralize algorithm selection in a versioned cryptoProvider registry so algorithms rotate without code rewrites.",
  },
];

function extractCryptoInventory(text) {
  const patterns = [
    { name: "MD5", family: "hash", pqcStatus: "broken", oid: "1.2.840.113549.2.5", re: /\bmd5\b/i },
    { name: "SHA-1", family: "hash", pqcStatus: "broken", oid: "1.3.14.3.2.26", re: /\bsha-?1\b/i },
    { name: "3DES", family: "symmetric", pqcStatus: "broken", oid: "1.2.840.113549.3.7", re: /\b(3des|des-cbc3)\b/i },
    { name: "AES-ECB", family: "symmetric", pqcStatus: "weak-mode", oid: "2.16.840.1.101.3.4.1.1", re: /\baes-\d+-ecb\b/i },
    { name: "RSA", family: "asymmetric", pqcStatus: "quantum-vulnerable", oid: "1.2.840.113549.1.1.1", re: /\b(rsa|RS256|ssh-rsa)\b/i },
    { name: "ECDSA / P-256", family: "asymmetric", pqcStatus: "quantum-vulnerable", oid: "1.2.840.10045.3.1.7", re: /\b(prime256v1|secp256r1|secp256k1|ES256|ecrecover)\b/i },
    { name: "X25519", family: "key-exchange", pqcStatus: "classical-hndl-risk", oid: "1.3.101.110", re: /\b(x25519|curve25519)\b/i },
    { name: "X25519MLKEM768", family: "hybrid-kem", pqcStatus: "pqc-hybrid-ready", oid: "1.3.6.1.4.1.22554.5.6.1", re: /\b(x25519mlkem768|mlkem768x25519)\b/i },
    { name: "ML-KEM-768", family: "kem", pqcStatus: "nist-fips-203", oid: "2.16.840.1.101.3.4.4.2", re: /\bml-?kem-?768\b/i },
    { name: "ML-DSA-65", family: "signature", pqcStatus: "nist-fips-204", oid: "2.16.840.1.101.3.4.3.18", re: /\bml-?dsa-?65\b/i },
    { name: "sntrup761x25519", family: "hybrid-kem", pqcStatus: "pqc-hybrid-ready", oid: "openssh-sntrup761", re: /\bsntrup761x25519/i },
    { name: "SHA-384", family: "hash", pqcStatus: "cnsa-2.0-approved", oid: "2.16.840.1.101.3.4.2.2", re: /\bsha-?384\b/i },
  ];
  return patterns.filter((p) => p.re.test(text)).map(({ name, family, pqcStatus, oid }) => ({ name, family, pqcStatus, oid }));
}

export function auditCryptoArtifacts({ text = "", filename = "artifact.conf", target = "" } = {}) {
  const source = String(text || "");
  if (!source.trim()) {
    return {
      ok: false,
      error: "Empty artifact text provided",
    };
  }
  const findings = [];
  let penalty = 0;
  for (const rule of RULES) {
    if (rule.detect(source)) {
      findings.push({
        ruleId: rule.ruleId,
        severity: rule.severity,
        nistRef: rule.nistRef,
        title: rule.title,
        remediation: rule.fix,
      });
      penalty += rule.weight;
    }
  }
  const score = Math.max(0, 100 - penalty);
  const criticalOrHigh = findings.filter((f) => f.severity === "CRITICAL" || f.severity === "HIGH").length;
  const verdict = criticalOrHigh > 0 || score < 60 ? "BLOCK" : findings.length > 0 ? "WARN" : "PASS";
  const inventory = extractCryptoInventory(source);
  const hybridReady = inventory.some((i) => i.pqcStatus === "pqc-hybrid-ready" || i.pqcStatus.startsWith("nist-fips"));

  return {
    ok: true,
    filename,
    target: target || filename,
    verdict,
    readinessScore: score,
    hybridPqcReady: hybridReady,
    findingsCount: findings.length,
    findings,
    detectedPrimitives: inventory,
    summary:
      verdict === "PASS"
        ? "Artifact aligns with NIST IR 8547 / CNSA 2.0 hybrid post-quantum baselines."
        : `Detected ${findings.length} PQC readiness issue(s) (${criticalOrHigh} CRITICAL/HIGH); apply hybrid KEX and crypto-agility patches.`,
    reportUrl: `${CANONICAL_URL}/report?scenario=${encodeURIComponent(filename)}`,
  };
}

function defaultTlsConnect({ host, port, servername, timeoutMs = 5000 }) {
  return new Promise((resolve, reject) => {
    const socket = tls.connect(
      {
        host,
        port,
        servername,
        rejectUnauthorized: false,
        ALPNProtocols: ["h2", "http/1.1"],
      },
      () => {
        const protocol = socket.getProtocol?.() || null;
        const cipher = socket.getCipher?.() || null;
        const eph = socket.getEphemeralKeyInfo?.() || null;
        const cert = socket.getPeerCertificate?.(false) || {};
        socket.end();
        resolve({
          protocol,
          cipher,
          ephemeralKeyInfo: eph,
          certValidTo: cert.valid_to || null,
          certValidFrom: cert.valid_from || null,
          certBits: cert.bits || null,
          certSubject: cert.subject?.CN || servername,
          certIssuer: cert.issuer?.O || cert.issuer?.CN || null,
        });
      }
    );
    socket.setTimeout(timeoutMs, () => {
      socket.destroy(new Error("TLS handshake timeout"));
    });
    socket.on("error", (err) => reject(err));
  });
}

export async function probeLiveTls(rawUrl, deps = {}) {
  const safe = await assertSafePublicUrl(rawUrl, deps);
  if (!safe.ok) {
    return { ok: false, error: safe.error };
  }
  const parsed = safe.url;
  const host = parsed.hostname;
  const port = Number(parsed.port || 443);
  const ip = safe.resolvedIps[0];
  const connectFn = deps.tlsConnectFn || defaultTlsConnect;

  let tlsInfo;
  try {
    tlsInfo = await connectFn({ host: ip, port, servername: host });
  } catch (err) {
    return { ok: false, error: `TLS probe failed: ${err.message}`, url: parsed.toString() };
  }

  const findings = [];
  let penalty = 0;
  const proto = String(tlsInfo.protocol || "");
  const ephName = String(tlsInfo.ephemeralKeyInfo?.name || "");
  const cipherName = String(tlsInfo.cipher?.name || "");

  if (!proto.includes("TLSv1.3")) {
    findings.push({
      ruleId: "PQC-03",
      severity: "HIGH",
      title: `Negotiated ${proto || "unknown"} instead of TLSv1.3`,
      remediation: "Upgrade edge TLS to TLS 1.3 with hybrid X25519MLKEM768.",
    });
    penalty += 22;
  }

  const hasHybridPqc = /mlkem|kyber|x25519mlkem768/i.test(`${ephName} ${cipherName}`);
  if (!hasHybridPqc) {
    findings.push({
      ruleId: "PQC-03",
      severity: "HIGH",
      title: `Classical key exchange (${ephName || cipherName || "classical"}) without ML-KEM hybrid KEX`,
      remediation: "Enable OpenSSL 3.5+ / BoringSSL X25519MLKEM768 hybrid group on edge termination.",
    });
    penalty += 18;
  }

  let certDaysRemaining = null;
  if (tlsInfo.certValidTo) {
    const expMs = Date.parse(tlsInfo.certValidTo);
    if (Number.isFinite(expMs)) {
      certDaysRemaining = Math.round((expMs - Date.now()) / 86400000);
      if (certDaysRemaining > 90) {
        findings.push({
          ruleId: "PQC-09",
          severity: "MEDIUM",
          title: `Certificate validity spans ${certDaysRemaining}d remaining (>47d 2029 ACME target)`,
          remediation: "Automate <=47-day ACME rotation and verify buffer headroom for ML-DSA chains.",
        });
        penalty += 8;
      }
    }
  }

  if (tlsInfo.certBits && (Number(tlsInfo.certBits) === 512 || Number(tlsInfo.certBits) === 768 || Number(tlsInfo.certBits) === 1024)) {
    findings.push({
      ruleId: "PQC-01",
      severity: "CRITICAL",
      title: `Weak peer certificate key size (${tlsInfo.certBits} bits)`,
      remediation: "Replace weak leaf certificate immediately.",
    });
    penalty += 25;
  }

  const score = Math.max(0, 100 - penalty);
  const verdict = findings.some((f) => f.severity === "CRITICAL" || f.severity === "HIGH")
    ? "BLOCK"
    : findings.length > 0
    ? "WARN"
    : "PASS";

  return {
    ok: true,
    url: parsed.toString(),
    hostname: host,
    resolvedIp: ip,
    verdict,
    readinessScore: score,
    hybridPqcNegotiated: hasHybridPqc,
    tls: {
      protocol: proto,
      cipher: cipherName,
      ephemeralKeyInfo: tlsInfo.ephemeralKeyInfo,
      certSubject: tlsInfo.certSubject,
      certIssuer: tlsInfo.certIssuer,
      certDaysRemaining,
    },
    findingsCount: findings.length,
    findings,
  };
}

export function generateCbomAndMigration({ text = SAMPLE_VULNERABLE_ARTIFACT, domain = "api.example.com", target = "service" } = {}) {
  const audit = auditCryptoArtifacts({ text, filename: target, target });
  if (!audit.ok) return audit;

  const cbom = {
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    serialNumber: `urn:uuid:pqcguard-${Date.now()}`,
    version: 1,
    metadata: {
      timestamp: new Date().toISOString(),
      tools: [{ vendor: "Psyverse", name: "PQCGuard x402", version: "1.0.0" }],
      component: { type: "application", name: target },
    },
    components: audit.detectedPrimitives.map((prim, idx) => ({
      "bom-ref": `crypto-asset-${idx + 1}`,
      type: "cryptographic-asset",
      name: prim.name,
      cryptoProperties: {
        assetType: "algorithm",
        algorithmProperties: {
          primitive: prim.family,
          nistQuantumSecurityLevel: prim.pqcStatus.includes("pqc") || prim.pqcStatus.includes("fips") ? 3 : 0,
        },
        oid: prim.oid,
      },
      properties: [{ name: "pqcguard:status", value: prim.pqcStatus }],
    })),
  };

  const nginxPatch = `server {
  listen 443 ssl http2;
  server_name ${domain};
  ssl_protocols TLSv1.3;
  ssl_ecdh_curve X25519MLKEM768:X25519;
  ssl_prefer_server_ciphers off;
  ssl_stapling on;
}`;

  const opensshPatch = `# OpenSSH 9.9+ / 10.0 Hybrid Post-Quantum Baseline
KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512
PubkeyAcceptedAlgorithms ssh-ed25519,sk-ssh-ed25519@openssh.com
Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com`;

  const nodeAgilityPatch = `export function resolveCryptoSuite(env = process.env) {
  return {
    hashAlgorithm: env.PQC_HASH || "sha384",
    keyExchange: env.PQC_KEX || "X25519MLKEM768:X25519",
    signingKid: env.SIGNING_KID || "v2-pqc-ready",
  };
}`;

  return {
    ok: true,
    audit,
    cbom,
    patches: {
      nginxPatch,
      opensshPatch,
      nodeAgilityPatch,
    },
  };
}

export function calculatePqcTco({
  reposCount = 18,
  endpointsCount = 25,
  engineersCount = 6,
  vendorMonthlyUsd = 3500,
  manualHoursPerRepo = 4,
  engHourlyUsd = 95,
} = {}) {
  const repos = Math.max(1, Number(reposCount) || 1);
  const endpoints = Math.max(1, Number(endpointsCount) || 1);
  const engineers = Math.max(1, Number(engineersCount) || 1);
  const vendorAnnualUsd = Math.max(0, Number(vendorMonthlyUsd) || 0) * 12;
  const manualAuditUsd = Math.round(repos * Math.max(0.5, Number(manualHoursPerRepo) || 4) * Math.max(20, Number(engHourlyUsd) || 95));
  const x402ApiAnnualUsd = Number((((repos + endpoints) * 12) * 0.01).toFixed(2));
  const mitKitOneTimeUsd = 19;
  const netYear1SavingsUsd = Math.max(0, Math.round(vendorAnnualUsd + manualAuditUsd - mitKitOneTimeUsd));

  return {
    ok: true,
    inputs: {
      reposCount: repos,
      endpointsCount: endpoints,
      engineersCount: engineers,
      vendorMonthlyUsd: Number(vendorMonthlyUsd) || 0,
    },
    vendorAnnualUsd,
    manualEngineeringAuditUsd: manualAuditUsd,
    pqcGuardApiAnnualUsd: x402ApiAnnualUsd,
    pqcGuardMitKitOneTimeUsd: mitKitOneTimeUsd,
    netYear1SavingsUsd,
    recommendation:
      repos <= 3
        ? `Pay-per-audit via $0.01 Base USDC x402 API ($${x402ApiAnnualUsd}/yr)`
        : `Self-host the $19 MIT PQC Migration Kit across all ${repos} repos & ${endpoints} TLS endpoints to save $${netYear1SavingsUsd.toLocaleString()}/yr.`,
  };
}

export function getSampleAudit(scenario = "legacy_tls_rsa_jwt") {
  const chosen = SAMPLE_SCENARIOS_DATA[scenario] || SAMPLE_SCENARIOS_DATA.legacy_tls_rsa_jwt;
  return {
    scenario: SAMPLE_SCENARIOS_DATA[scenario] ? scenario : "legacy_tls_rsa_jwt",
    ...auditCryptoArtifacts({ text: chosen.text, filename: chosen.filename, target: chosen.filename }),
  };
}

export function generateFixtures() {
  return {
    ok: true,
    standard: "NIST IR 8547 / SP 800-131A Rev 3 / CNSA 2.0",
    scenarios: Object.entries(SAMPLE_SCENARIOS_DATA).map(([key, val]) => ({
      id: key,
      filename: val.filename,
      artifact: val.text,
      expectedAudit: auditCryptoArtifacts({ text: val.text, filename: val.filename, target: val.filename }),
    })),
  };
}
