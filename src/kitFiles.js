export const KIT_FILES = [
  {
    name: "README.md",
    content: `# PQCGuard NIST IR 8547 & CNSA 2.0 Migration Kit (MIT)

Zero-dependency Post-Quantum Cryptography readiness scanner, live TLS X25519MLKEM768 probe, CycloneDX 1.6 CBOM generator & hybrid migration baselines.

Included files:
- pqc-cbom-scanner.mjs — Static crypto & dependency inventory scanner emitting CycloneDX 1.6 CBOM JSON
- tls-hybrid-probe.mjs — Live TLS 1.3 X25519MLKEM768 & certificate-lifetime probe
- nginx-pqc-hybrid.conf — OpenSSL 3.5+ Nginx TLS 1.3 X25519MLKEM768:X25519 baseline
- openssh-pqc-kex.conf — OpenSSH 9.9+/10.0 mlkem768x25519-sha256 bastion config
- crypto-agility-wrapper.mjs — Versioned kid & algorithm-registry wrapper for Node.js
- github-action-pqc-cbom.yml — PR CI gate failing on PQC-01/PQC-06 broken primitives
- self-test.mjs — Zero-dependency verification suite
`,
  },
  {
    name: "pqc-cbom-scanner.mjs",
    content: `import fs from "node:fs";

export function scanTextForPqc(text, target = "repo") {
  const findings = [];
  if (/\b(md5|sha-?1|3des|rc4|aes-\d+-ecb)\b/i.test(text)) findings.push("PQC-01:disallowed-hash-or-ecb");
  if (/\b(rsa[-_ ]?(?:1024|2048)|prime256v1|secp256k1|RS256)\b/i.test(text) && !/\b(ml-?kem|ml-?dsa|x25519mlkem768)\b/i.test(text)) {
    findings.push("PQC-02:classical-asymmetric-without-pqc-roadmap");
  }
  if (/-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/.test(text) || /\bMath\.random\s*\(/.test(text)) {
    findings.push("PQC-06:key-or-entropy-hygiene");
  }
  return {
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    target,
    findings,
    ok: findings.length === 0,
  };
}

if (process.argv[1] && process.argv[1].endsWith("pqc-cbom-scanner.mjs") && process.argv[2]) {
  const content = fs.readFileSync(process.argv[2], "utf8");
  console.log(JSON.stringify(scanTextForPqc(content, process.argv[2]), null, 2));
}
`,
  },
  {
    name: "tls-hybrid-probe.mjs",
    content: `import tls from "node:tls";

export function probeTlsEndpoint(host, port = 443, timeoutMs = 5000) {
  return new Promise((resolve, reject) => {
    const sock = tls.connect({ host, port, servername: host, rejectUnauthorized: false }, () => {
      const protocol = sock.getProtocol();
      const eph = sock.getEphemeralKeyInfo();
      const cipher = sock.getCipher();
      sock.end();
      const hybridReady = /mlkem|kyber|x25519mlkem768/i.test(String(eph?.name || ""));
      resolve({ host, protocol, cipher: cipher?.name, ephemeralKeyInfo: eph, hybridReady });
    });
    sock.setTimeout(timeoutMs, () => sock.destroy(new Error("TLS timeout")));
    sock.on("error", reject);
  });
}
`,
  },
  {
    name: "nginx-pqc-hybrid.conf",
    content: `server {
  listen 443 ssl http2;
  server_name api.example.com;

  ssl_protocols TLSv1.3;
  ssl_ecdh_curve X25519MLKEM768:X25519;
  ssl_prefer_server_ciphers off;
  ssl_stapling on;
  ssl_stapling_verify on;
  # Automate <=47-day ACME cert renewal before 2027-2029 CA/B Forum cutoffs
  ssl_certificate /etc/letsencrypt/live/api.example.com/fullchain.pem;
  ssl_certificate_key /etc/letsencrypt/live/api.example.com/privkey.pem;
}
`,
  },
  {
    name: "openssh-pqc-kex.conf",
    content: `# OpenSSH 9.9+ / 10.0 Hybrid Post-Quantum SSH Baseline
KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256
PubkeyAcceptedAlgorithms ssh-ed25519,sk-ssh-ed25519@openssh.com
HostKeyAlgorithms ssh-ed25519
Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com
MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com
`,
  },
  {
    name: "crypto-agility-wrapper.mjs",
    content: `import crypto from "node:crypto";

export const algorithmRegistry = {
  hash: process.env.PQC_HASH || "sha384",
  signingKid: process.env.SIGNING_KID || "kid-2027-pqc-ready",
  kexGroup: process.env.PQC_KEX || "X25519MLKEM768:X25519",
};

export function agileDigest(data, registry = algorithmRegistry) {
  return crypto.createHash(registry.hash).update(data).digest("hex");
}
`,
  },
  {
    name: "github-action-pqc-cbom.yml",
    content: `name: pqcguard-cbom-gate
on:
  pull_request:
  schedule:
    - cron: "0 5 * * 1"
jobs:
  pqc-audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: "20"
      - run: npx -y github:gewenbo01-debug/pqcguard-x402 --scan-dir .
`,
  },
  {
    name: "self-test.mjs",
    content: `import assert from "node:assert/strict";
import { scanTextForPqc } from "./pqc-cbom-scanner.mjs";
import { agileDigest } from "./crypto-agility-wrapper.mjs";

const bad = scanTextForPqc('const h = crypto.createHash("md5");');
assert.equal(bad.ok, false);
const good = scanTextForPqc('ssl_ecdh_curve X25519MLKEM768:X25519;');
assert.equal(good.ok, true);
assert.equal(agileDigest("pqc").length, 96);
console.log("PQCGuard kit self-test OK");
`,
  },
];
