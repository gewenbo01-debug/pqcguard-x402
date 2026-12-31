export const PORT = Number(process.env.PORT || 3000);
export const SERVICE_ID = "io.github.gewenbo01-debug/pqcguard-x402";
export const SERVICE_NAME = "PQCGuard x402";
export const SERVICE_VERSION = "1.0.0";
export const CANONICAL_URL = "https://pqcguard.psyverse.fun";
export const HUB_URL = "https://sovereign-ai.psyverse.fun";
export const PAYMENT_PORTAL = "https://psyverse.fun/payment";
export const PAYPAL_URL = "https://paypal.me/gewenbo888/19";
export const GITHUB_REPO_URL = "https://github.com/gewenbo01-debug/pqcguard-x402";
export const GLAMA_CONNECTOR_URL = "https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/pqcguard-x402";
export const GLAMA_BADGE_URL = "https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/pqcguard-x402/badges/score.svg";

export const PAY_TO_ADDRESS = "0x240C74A953Fc04Fe8cD713c68b53e94d9b449F8C";
export const BASE_USDC_ADDRESS = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
export const FACILITATOR_URL = process.env.X402_FACILITATOR_URL || "https://facilitator.payapi.network";

export const PQCGUARD_SIGNING_SECRET =
  process.env.PQCGUARD_SIGNING_SECRET || "pqcguard-x402-v1-hmac-signing-key-gewenbo";

// Priced at $0.01 USDC so every endpoint qualifies for AgenticTrade, x402dash, x402scan, and PayAPI Market.
export const PRICING = {
  auditUsd: 0.01,
  auditAtomic: "10000",
  cbomUsd: 0.01,
  cbomAtomic: "10000",
  tcoUsd: 0.01,
  tcoAtomic: "10000",
  fixturesUsd: 0.01,
  fixturesAtomic: "10000",
  kitUsd: 19,
};

export const EVM_PAYMENT_CHAINS = {
  base: {
    id: "base",
    chainId: 8453,
    name: "Base Mainnet",
    rpc: process.env.BASE_RPC_URL || "https://base-rpc.publicnode.com",
    tokens: { USDC: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" },
    decimals: 6,
    explorer: "https://basescan.org/tx/",
  },
  arbitrum: {
    id: "arbitrum",
    chainId: 42161,
    name: "Arbitrum One",
    rpc: process.env.ARBITRUM_RPC_URL || "https://arbitrum-one-rpc.publicnode.com",
    tokens: {
      USDC: "0xaf88d065e77c8cC2239327C5EDb3A432268e5831",
      USDT: "0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9",
    },
    decimals: 6,
    explorer: "https://arbiscan.io/tx/",
  },
  polygon: {
    id: "polygon",
    chainId: 137,
    name: "Polygon PoS",
    rpc: process.env.POLYGON_RPC_URL || "https://polygon-bor-rpc.publicnode.com",
    tokens: {
      USDC: "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359",
      USDT: "0xc2132D05D31c914a87C6611C10748AEb04B58e8F",
    },
    decimals: 6,
    explorer: "https://polygonscan.com/tx/",
  },
  ethereum: {
    id: "ethereum",
    chainId: 1,
    name: "Ethereum Mainnet",
    rpc: process.env.ETH_RPC_URL || "https://ethereum-rpc.publicnode.com",
    tokens: {
      USDC: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
      USDT: "0xdAC17F958D2ee523a2206206994597C13D831ec7",
    },
    decimals: 6,
    explorer: "https://etherscan.io/tx/",
  },
  optimism: {
    id: "optimism",
    chainId: 10,
    name: "Optimism",
    rpc: process.env.OPTIMISM_RPC_URL || "https://mainnet.optimism.io",
    tokens: {
      USDC: "0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85",
      USDT: "0x94b008aA00579c1307B0EF2c499aD98a8ce58e58",
    },
    decimals: 6,
    explorer: "https://optimistic.etherscan.io/tx/",
  },
};

export const SAMPLE_SCENARIOS = [
  { id: "legacy_tls_rsa_jwt", label: "Legacy Nginx TLS 1.2 + RSA-2048 + RS256 JWT + MD5 (BLOCK)" },
  { id: "ssh_and_ecrecover_mix", label: "OpenSSH ssh-rsa + Solidity ecrecover + Static IV (BLOCK)" },
  { id: "hndl_tls13_no_mlkem", label: "TLS 1.3 X25519 Without ML-KEM-768 Hybrid KEX (WARN)" },
  { id: "cnsa20_hybrid_compliant", label: "NIST IR 8547 / CNSA 2.0 X25519MLKEM768 + ML-DSA-65 (PASS)" },
];

export const PQCGUARD_GUIDES = [
  {
    slug: "nist-ir-8547-pqc-migration-checklist",
    title: "PQCGuard vs Venafi & Keyfactor: NIST IR 8547 & CNSA 2.0 Migration Audit Checklist",
    description:
      "Compare lightweight CI Cryptography Bill of Materials (CBOM) scanning against enterprise PKI platforms for NIST SP 800-131A Rev 3 and 2030/2035 PQC deadlines.",
    summary:
      "NIST IR 8547 and NSA CNSA 2.0 set strict cutoffs deprecating RSA-2048, classical Diffie-Hellman, and ECDSA across public-key infrastructure and long-retention secrets. Waiting until 2030 exposes encrypted traffic recorded today to Harvest-Now-Decrypt-Later attacks. PQCGuard scans codebases, TLS configs, and live endpoints in under 10ms across 10 deterministic rules (PQC-01..PQC-10) without agent installs.",
    competitor: "Venafi / Keyfactor Enterprise PKI Discovery ($2,500-$6,000/mo)",
    competitorRule:
      "Choose Venafi or Keyfactor if your organization operates multi-thousand-node internal hardware security modules, Windows Active Directory auto-enrollment, and regulated bank audit committees; choose PQCGuard when engineering and DevSecOps teams need instant <10ms static CBOM discovery, Nginx/OpenSSH hybrid KEX patches, and CI gates with zero recurring SaaS contracts.",
    pitfalls: [
      "Continuing to issue SHA-1, MD5, or RSA-1024 signatures violates NIST SP 800-131A Rev 3 immediately and breaks compliance audits.",
      "Hardcoding RSA-2048 or secp256r1 directly inside JWT verifiers and TLS termination blocks blocks crypto-agility when ML-DSA-65 rolls out.",
      "Missing a CycloneDX 1.6 Cryptography Bill of Materials leaves security teams blind to transitive npm, Cargo, and Go crypto dependencies.",
    ],
    rows: [
      ["Deployment & Pricing", "$0/mo self-hosted ($19 MIT kit or $0.01/call)", "$2,500-$6,000/month enterprise license + onboarding"],
      ["NIST IR 8547 Rule Coverage", "10 deterministic PQC-01..PQC-10 checks in <10ms", "Network sensor discovery across managed hosts"],
      ["CBOM Export Format", "Instant CycloneDX 1.6 JSON + SARIF-ready findings", "Proprietary dashboard + CSV/PDF compliance exports"],
      ["CI/CD & Agent Footprints", "Zero-dependency Node CLI & stdio MCP server", "Requires enterprise collectors and credentialed scanners"],
    ],
    faqs: [
      {
        q: "When do NIST IR 8547 and CNSA 2.0 deprecate RSA-2048 and ECDSA?",
        a: "NIST IR 8547 targets deprecation of 112-bit classical asymmetric algorithms after 2030 and full disallowance after 2035, while NSA CNSA 2.0 mandates ML-KEM-1024 and ML-DSA-87 readiness for national security software and networking much earlier.",
      },
      {
        q: "Why does PQC migration matter before large fault-tolerant quantum computers exist?",
        a: "Adversaries capture encrypted TLS sessions, backups, and VPN handshakes today under Harvest-Now-Decrypt-Later campaigns to decrypt once quantum capability matures.",
      },
      {
        q: "What algorithms replace RSA and ECDH under FIPS 203, 204, and 205?",
        a: "FIPS 203 standardizes ML-KEM (Kyber) for key encapsulation, FIPS 204 standardizes ML-DSA (Dilithium) for digital signatures, and FIPS 205 standardizes stateless hash-based SLH-DSA (SPHINCS+).",
      },
      {
        q: "Does PQCGuard upload source code or private keys to external servers?",
        a: "No. Both the CLI and stdio MCP mode inspect files locally with zero network egress; only the optional live TLS hostname probe opens an outbound TLS handshake.",
      },
      {
        q: "What is inside the $19 PQCGuard MIT kit versus the $0.01 Base USDC API?",
        a: "The $0.01 Base USDC x402 API runs stateless audits per request, whereas the $19 MIT kit delivers all 8 source files for offline CI pipelines, CBOM generation, and Nginx/OpenSSH hybrid templates.",
      },
    ],
  },
  {
    slug: "tls-x25519mlkem768-nginx-probe",
    title: "PQCGuard vs SSL Labs: Auditing TLS 1.3 X25519MLKEM768 Hybrid Key Exchange in Nginx & Node",
    description:
      "Test live HTTPS endpoints and Nginx/OpenSSL 3.5 configs for X25519MLKEM768 hybrid key exchange, TLS 1.2 downgrade risk, and 47-day certificate agility.",
    summary:
      "Standard TLS graders still award A+ to endpoints negotiating classical X25519 only, leaving session traffic vulnerable to Harvest-Now-Decrypt-Later capture. Upgrading to OpenSSL 3.5+ with ssl_ecdh_curve X25519MLKEM768:X25519 protects TLS 1.3 handshakes immediately while keeping backward compatibility. PQCGuard inspects both live TLS sockets and reverse-proxy configs.",
    competitor: "Qualys SSL Labs & Traditional TLS Scanners ($0 web / Enterprise $200+/mo)",
    competitorRule:
      "Choose Qualys SSL Labs if you want a broad public browser-matrix report across legacy Windows/Android handshakes; choose PQCGuard when you need deterministic CI checks for X25519MLKEM768 hybrid KEX, private Nginx/Caddy file linting, and automated config patches.",
    pitfalls: [
      "Leaving TLSv1.2 enabled on public APIs lets passive collectors force classical ECDHE handshakes that lack ML-KEM post-quantum encapsulation.",
      "Using OpenSSL builds older than 3.5 or BoringSSL forks without hybrid groups silently falls back to classical X25519 even when clients advertise X25519MLKEM768.",
      "Hardcoding 398-day TLS cert workflows fails upcoming 47-day maximum certificate validity mandates and larger ML-DSA chain sizes.",
    ],
    rows: [
      ["Hybrid PQC KEX Probe", "Explicitly flags missing X25519MLKEM768 / ML-KEM-768", "Primarily scores classical cipher suites and HSTS"],
      ["Static Config Linting", "Audits nginx.conf, Caddyfile, Envoy & Node tls options", "Live public HTTPS URLs only"],
      ["Certificate Lifetime Check", "Flags >47-day certs for 2027-2029 ACME agility", "Checks basic expiry and chain trust"],
      ["Remediation Output", "Emits exact Nginx & Node.js TLS 1.3 hybrid snippets", "Manual advisory notes only"],
    ],
    faqs: [
      {
        q: "Does X25519MLKEM768 break older browsers or curl clients?",
        a: "No. Configuring X25519MLKEM768:X25519 in OpenSSL 3.5 or Cloudflare/BoringSSL negotiates hybrid post-quantum key exchange for modern Chrome/Firefox/curl while cleanly falling back to X25519 for older clients.",
      },
      {
        q: "Why does OpenSSL 3.5 matter for Nginx PQC readiness?",
        a: "OpenSSL 3.5 added native FIPS 203 ML-KEM and hybrid X25519MLKEM768 support without requiring out-of-tree oqsprovider patches.",
      },
      {
        q: "How big is the TLS ClientHello overhead for X25519MLKEM768?",
        a: "ML-KEM-768 adds roughly 1.1 KB to the ClientHello, which fits inside standard initial congestion windows but can expose broken middlebox MTU assumptions.",
      },
      {
        q: "Should we disable TLS 1.2 on internal service-to-service meshes?",
        a: "Yes. Internal gRPC and API gateways controlled by your team should enforce TLS 1.3 minimum so classical RSA or static-group downgrades are impossible.",
      },
      {
        q: "Can PQCGuard test internal staging hosts safely?",
        a: "Run the offline CLI or stdio MCP locally inside your VPC; the hosted web probe enforces strict SSRF blocking on private IPv4 and loopback ranges.",
      },
    ],
  },
  {
    slug: "cyclonedx-cbom-generator-vs-sandboxaq",
    title: "PQCGuard vs SandboxAQ AQtive Guard: Generating CycloneDX 1.6 CBOMs in CI Without Agents",
    description:
      "Generate CycloneDX 1.6 Cryptography Bill of Materials (CBOM) JSON from package.json, Cargo.toml, go.mod, and PEM/JOSE configs in milliseconds.",
    summary:
      "Regulators and enterprise buyers increasingly require a Cryptography Bill of Materials (CBOM) alongside SBOMs to prove where RSA, ECDSA, SHA-1, and legacy OpenSSL bindings live. Full runtime dynamic instrumentation suites demand heavy cluster agents and six-figure procurement cycles. PQCGuard emits deterministic CycloneDX 1.6 CBOM JSON directly from manifests and source artifacts.",
    competitor: "SandboxAQ AQtive Guard / IBM Quantum Safe Explorer ($3,000-$8,000/mo)",
    competitorRule:
      "Choose SandboxAQ AQtive Guard if you need runtime eBPF kernel tracing across legacy Java/C++ mainframes; choose PQCGuard when modern Node, Rust, Go, and Python teams want fast static CycloneDX 1.6 CBOM artifacts in pull-request CI.",
    pitfalls: [
      "Legacy npm libraries like node-forge and crypto-js default to PKCS#1 v1.5, ECB, or MD5 primitives that silently fail PQC-01 and PQC-08 checks.",
      "Tracking SBOM packages alone misses inline crypto calls like crypto.createCipheriv('aes-256-ecb') or hardcoded JWT HS256/RS256 headers.",
      "Shipping unversioned custom crypto spreadsheets instead of CycloneDX 1.6 cryptoProperties blocks automated GRC ingestion.",
    ],
    rows: [
      ["CBOM Standard", "Native CycloneDX 1.6 JSON cryptoProperties output", "Enterprise telemetry + proprietary reporting"],
      ["Runtime Overhead", "0% production CPU overhead (static + TLS handshake)", "Continuous JVM/eBPF runtime trace agents"],
      ["Time to First CBOM", "<10 milliseconds via CLI, MCP, or POST /api/pqc/cbom", "Weeks of cluster deployment and collector tuning"],
      ["Cost Structure", "$19 one-time MIT kit or $0.01/call x402 API", "Annual enterprise contract ($36k+/yr)"],
    ],
    faqs: [
      {
        q: "What is a Cryptography Bill of Materials (CBOM) in CycloneDX 1.6?",
        a: "CycloneDX 1.6 introduces dedicated cryptoProperties fields on components to inventory algorithms, key sizes, padding modes, certificates, and OIDs in machine-readable JSON.",
      },
      {
        q: "Which dependency manifests does PQCGuard inspect for cryptographic exposure?",
        a: "It scans package.json, Cargo.toml, go.mod, requirements.txt, Nginx/Caddy/OpenSSH configs, Solidity contracts, and inline crypto API calls.",
      },
      {
        q: "How do teams prioritize which findings in a CBOM to fix first?",
        a: "Fix broken primitives (MD5, SHA-1, ECB, hardcoded keys) immediately, then add hybrid ML-KEM to external TLS/VPN boundaries against Harvest-Now-Decrypt-Later risk, followed by long-lived signature agility.",
      },
      {
        q: "Can AI coding agents consume PQCGuard CBOMs automatically?",
        a: "Yes. Both POST /api/pqc/cbom and the /mcp generate_pqc_cbom tool return structured JSON components plus copy-pasteable config patches.",
      },
      {
        q: "Is CycloneDX 1.6 compatible with existing SBOM pipelines?",
        a: "Yes. Components carry standard CycloneDX component types alongside cryptoProperties so existing dependency-track workflows can parse them.",
      },
    ],
  },
  {
    slug: "jwt-ssh-post-quantum-agility",
    title: "PQCGuard vs OpenSSH 10 Audit: Eliminating ssh-rsa & RS256 Quantum Harvest Risks",
    description:
      "Audit SSH host keys, sshd_config KexAlgorithms, and long-lived JWT RS256/ES256 tokens for OpenSSH 10 mlkem768x25519-sha256 and key-agility readiness.",
    summary:
      "OpenSSH 9.9 and 10.0 switched default key exchange to mlkem768x25519-sha256, yet production bastions and CI runners still carry pinned ssh-rsa, ecdsa-sha2-nistp256, and hardcoded JWT RS256 signing blocks. PQCGuard flags stale KexAlgorithms and non-agile token signers before compliance scanners or quantum session capture catch them.",
    competitor: "Manual OpenSSH Audit & Custom Rego Policies ($0 DIY / 15-30 hrs eng time)",
    competitorRule:
      "Choose custom OPA Rego policies if your platform team already maintains centralized SSH bastion policy engines; choose PQCGuard when you want immediate PQC-04/PQC-05 rules and pre-tested OpenSSH 10 hybrid templates.",
    pitfalls: [
      "Pinning KexAlgorithms to curve25519-sha256 alone in sshd_config overrides OpenSSH 9.9+/10.0 post-quantum defaults.",
      "Issuing multi-year JWT or OAuth refresh tokens signed with RS256 without kid header rotation prevents seamless ML-DSA or hybrid cutover.",
      "Leaving deprecated ssh-rsa or ssh-dss in PubkeyAcceptedAlgorithms exposes legacy host automation to weak signature downgrades.",
    ],
    rows: [
      ["OpenSSH KEX Check", "Verifies mlkem768x25519-sha256 or sntrup761x25519-sha512", "Manual ssh -Q kex inspection per host"],
      ["JWT Agility Audit", "Flags hardcoded RS256/ES256 lacking kid rotation", "Requires manual grep across auth microservices"],
      ["Config Synthesis", "Emits hardened sshd_config & agility wrapper JS", "Write and test config syntax by hand"],
      ["Deterministic CI Exit", "Exits code 2 on BLOCK for GitHub Actions gates", "Custom bash scripting per repository"],
    ],
    faqs: [
      {
        q: "What KexAlgorithms should OpenSSH 9.9+ and 10.0 servers enforce?",
        a: "Prioritize mlkem768x25519-sha256 and sntrup761x25519-sha512 ahead of classical curve25519-sha256 while disabling diffie-hellman-group1-sha1 and group14-sha1.",
      },
      {
        q: "Why are JWT signatures lower urgency than TLS encryption for PQC, yet still flagged?",
        a: "Authentication tokens cannot be retroactively forged before a quantum computer exists, so HNDL affects encryption first; however, hardcoded algorithm switches cause multi-month outages if key-agility (kid) is absent.",
      },
      {
        q: "Does sntrup761x25519-sha512 still protect SSH sessions if NIST ML-KEM is unavailable?",
        a: "Yes. Streamlined NTRU Prime + X25519 hybrid has shipped in OpenSSH since 9.0 and provides strong post-quantum confidentiality on older OpenSSH 9.x nodes.",
      },
      {
        q: "How do I audit sshd_config offline with PQCGuard?",
        a: "Run npx -y github:gewenbo01-debug/pqcguard-x402 --scan /etc/ssh/sshd_config to inspect KEX, ciphers, and PubkeyAcceptedAlgorithms with zero network access.",
      },
      {
        q: "Can PQCGuard also detect leaked PEM private keys in SSH/JWT repos?",
        a: "Yes. Rule PQC-06 immediately raises a CRITICAL finding whenever inline BEGIN PRIVATE KEY blocks or static IV literals appear in code.",
      },
    ],
  },
  {
    slug: "web3-ecrecover-post-quantum-roadmap",
    title: "PQCGuard vs Manual Key Rotation: Auditing EVM ecrecover & Multisig Quantum Exposure",
    description:
      "Identify secp256k1 ecrecover dependencies, exposed public keys, and EIP-7702 / ERC-4337 account abstraction migration paths in Solidity and Web3 backends.",
    summary:
      "Every blockchain transaction sent from an EVM EOA reveals its raw secp256k1 public key on-chain forever, making high-value treasuries and hardcoded ecrecover contracts prime targets once Shor's algorithm becomes practical. PQCGuard flags raw ecrecover locks and static signer assumptions so Web3 teams can plan EIP-7702, ERC-4337, and hash-based/lattice signer upgrades early.",
    competitor: "Manual Smart Contract Security Audits ($5,000-$25,000/engagement)",
    competitorRule:
      "Choose Trail of Bits or OpenZeppelin if you need a full human smart-contract audit before mainnet protocol launches; choose PQCGuard for instant <10ms pre-audit screening of secp256k1/ecrecover rigidity across Solidity and signer backends.",
    pitfalls: [
      "Hardcoding raw ecrecover checks in Solidity without modular ERC-1271 signature validation prevents future post-quantum verifier upgrades.",
      "Reusing an EOA address for outgoing transactions exposes its secp256k1 public key permanently in mempool and block history.",
      "Using Math.random() or deterministic low-entropy seeds in off-chain relayers creates immediate classical key-recovery bugs today.",
    ],
    rows: [
      ["Solidity ecrecover Scan", "Flags rigid ecrecover vs ERC-1271/4337 abstraction (PQC-07)", "Manual line-by-line audit weeks later"],
      ["PRNG & Key Hygiene", "Detects Math.random(), static IVs & PEM leaks (PQC-06)", "Ad-hoc linter rules"],
      ["Off-Chain Signer Check", "Audits ethers/viem/jose backends + TLS RPC endpoints", "Often scoped out of Solidity-only audits"],
      ["Cost & Speed", "$0.01 Base USDC API or $19 MIT kit (<10ms)", "$5k+ and multi-week turnaround"],
    ],
    faqs: [
      {
        q: "Are hashed Ethereum addresses safe until their first outgoing transaction?",
        a: "An unused address only publishes the Keccak-256 hash of its public key, which resists quantum preimage attacks better than raw secp256k1; once an EOA signs one transaction, its public key is permanently public.",
      },
      {
        q: "How do EIP-7702 and ERC-4337 help Web3 post-quantum readiness?",
        a: "Account abstraction and ERC-1271 decouple authorization from fixed secp256k1 ecrecover, allowing smart accounts to verify Falcon, ML-DSA, or hash-based signatures via precompiles or ZK proofs.",
      },
      {
        q: "Does PQCGuard modify or broadcast any on-chain transactions?",
        a: "No. PQCGuard is strictly read-only static and TLS inspection software and never requests private keys or wallet signatures.",
      },
      {
        q: "What should Web3 backends fix first for PQC compliance?",
        a: "Upgrade public RPC/API TLS termination to X25519MLKEM768, rotate out any SHA-1/MD5/ECB helpers, and adopt ERC-1271 modular signature verifiers in new contracts.",
      },
      {
        q: "Can agents pay for PQCGuard audits directly with Base USDC?",
        a: "Yes. Every paid endpoint accepts standard x402 Base USDC EIP-3009 payments at $0.01 per call with instant settlement.",
      },
    ],
  },
];
