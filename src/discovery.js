import {
  BASE_USDC_ADDRESS,
  CANONICAL_URL,
  GITHUB_REPO_URL,
  HUB_URL,
  PAYMENT_PORTAL,
  PAY_TO_ADDRESS,
  PQCGUARD_GUIDES,
  PRICING,
  SERVICE_ID,
  SERVICE_NAME,
  SERVICE_VERSION,
} from "./config.js";
import {
  SAMPLE_VULNERABLE_ARTIFACT,
  calculatePqcTco,
  generateCbomAndMigration,
  getSampleAudit,
} from "./pqcEngine.js";

function buildAccept(amountAtomic, description, resourceUrl) {
  return [
    {
      scheme: "exact",
      network: "eip155:8453",
      amount: String(amountAtomic),
      maxAmountRequired: String(amountAtomic),
      asset: BASE_USDC_ADDRESS,
      payTo: PAY_TO_ADDRESS,
      resource: resourceUrl,
      description,
      mimeType: "application/json",
      maxTimeoutSeconds: 120,
      extra: {
        name: "USD Coin",
        version: "2",
        resource: resourceUrl,
        description,
      },
    },
  ];
}

export function buildX402Catalog(baseUrl = CANONICAL_URL) {
  const endpoints = [
    {
      method: "POST",
      url: `${baseUrl}/api/pqc/audit`,
      pricing: "$0.01 USDC (Base)",
      description:
        "10-rule NIST IR 8547 / CNSA 2.0 Post-Quantum readiness audit & live SSRF-safe TLS X25519MLKEM768 probe ($0.01 Base USDC)",
      accepts: buildAccept(
        PRICING.auditAtomic,
        "NIST IR 8547 / CNSA 2.0 Post-Quantum Readiness & TLS Probe ($0.01 Base USDC)",
        `${baseUrl}/api/pqc/audit`
      ),
    },
    {
      method: "POST",
      url: `${baseUrl}/api/pqc/cbom`,
      pricing: "$0.01 USDC (Base)",
      description:
        "Generate CycloneDX 1.6 Cryptography Bill of Materials (CBOM) JSON + Nginx/OpenSSH/Node PQC hybrid patches ($0.01 Base USDC)",
      accepts: buildAccept(
        PRICING.cbomAtomic,
        "CycloneDX 1.6 CBOM & PQC Hybrid Migration Generator ($0.01 Base USDC)",
        `${baseUrl}/api/pqc/cbom`
      ),
    },
    {
      method: "POST",
      url: `${baseUrl}/api/pqc/tco`,
      pricing: "$0.01 USDC (Base)",
      description:
        "Calculate annual PQC migration audit savings vs Keyfactor/Venafi/SandboxAQ ($0.01 Base USDC)",
      accepts: buildAccept(
        PRICING.tcoAtomic,
        "PQC Migration TCO & Enterprise PKI Savings Calculator ($0.01 Base USDC)",
        `${baseUrl}/api/pqc/tco`
      ),
    },
    {
      method: "GET",
      url: `${baseUrl}/api/pqc/fixtures`,
      pricing: "$0.01 USDC (Base)",
      description:
        "Calibrated vulnerable & CNSA 2.0 hybrid-compliant PQC audit fixtures ($0.01 Base USDC)",
      accepts: buildAccept(
        PRICING.fixturesAtomic,
        "Calibrated NIST IR 8547 / CNSA 2.0 PQC Test Fixtures ($0.01 Base USDC)",
        `${baseUrl}/api/pqc/fixtures`
      ),
    },
  ];

  return {
    version: "x402/2",
    x402Version: 2,
    service: `${SERVICE_NAME} — Post-Quantum Cryptography Readiness, TLS Probe & CycloneDX CBOM Auditor`,
    payTo: PAY_TO_ADDRESS,
    network: "eip155:8453",
    sampleUrl: `${baseUrl}/api/sample/audit`,
    resources: endpoints.map((e) => e.url),
    accepts: endpoints[0].accepts,
    endpoints,
    discovery: {
      mcp: `${baseUrl}/mcp`,
      mcpManifest: `${baseUrl}/.well-known/mcp.json`,
      openapi: `${baseUrl}/openapi.json`,
      llms: `${baseUrl}/llms.txt`,
    },
    hub: HUB_URL,
  };
}

export function buildMcpManifest(baseUrl = CANONICAL_URL) {
  return {
    name: SERVICE_ID,
    displayName: SERVICE_NAME,
    version: SERVICE_VERSION,
    description:
      "Post-Quantum Cryptography (NIST IR 8547 / CNSA 2.0) readiness auditor, live TLS X25519MLKEM768 probe & CycloneDX 1.6 CBOM generator via x402 ($0.01), MCP & CLI.",
    url: baseUrl,
    mcpEndpoint: `${baseUrl}/mcp`,
    transport: "streamable-http",
    repository: GITHUB_REPO_URL,
    paymentPortal: PAYMENT_PORTAL,
    payTo: PAY_TO_ADDRESS,
    hub: HUB_URL,
  };
}

export function buildOpenApiSpec(baseUrl = CANONICAL_URL) {
  const sample = getSampleAudit("legacy_tls_rsa_jwt");
  const cbomSample = generateCbomAndMigration({ text: SAMPLE_VULNERABLE_ARTIFACT, domain: "api.example.com" });
  const tcoSample = calculatePqcTco({});

  return {
    openapi: "3.1.0",
    info: {
      title: `${SERVICE_NAME} API`,
      version: SERVICE_VERSION,
      description:
        "Post-Quantum Cryptography readiness auditor (PQC-01..PQC-10), live TLS X25519MLKEM768 hybrid KEX probe & CycloneDX 1.6 CBOM generator.",
      "x-guidance":
        "Use free GET /api/sample/audit for calibrated demos. Call POST /api/pqc/audit ($0.01 Base USDC) or POST /api/pqc/cbom ($0.01 Base USDC) for live audits, or connect Streamable HTTP MCP at /mcp.",
    },
    servers: [{ url: baseUrl }],
    paths: {
      "/api/health": {
        get: { summary: "Service health & pricing metadata", responses: { 200: { description: "Healthy JSON payload" } } },
      },
      "/api/sample/audit": {
        get: {
          summary: "Free calibrated PQC readiness sample audit",
          parameters: [{ name: "scenario", in: "query", schema: { type: "string" } }],
          responses: { 200: { description: "Sample PQC audit output" } },
        },
      },
      "/api/pqc/audit": {
        post: {
          summary: "10-rule PQC readiness audit & live TLS X25519MLKEM768 probe",
          "x-payment-info": {
            payable: true,
            amountUsd: PRICING.auditUsd,
            network: "eip155:8453",
            asset: BASE_USDC_ADDRESS,
            payTo: PAY_TO_ADDRESS,
          },
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    text: { type: "string" },
                    url: { type: "string", format: "uri" },
                    filename: { type: "string" },
                  },
                },
                example: { text: "ssl_protocols TLSv1.2; ssl_ecdh_curve prime256v1;", filename: "nginx.conf" },
              },
            },
          },
          responses: {
            200: { description: "PQC audit findings & score", content: { "application/json": { example: sample } } },
            402: { description: "Payment Required (x402 Base USDC)" },
          },
        },
      },
      "/api/pqc/cbom": {
        post: {
          summary: "Generate CycloneDX 1.6 CBOM JSON & Nginx/OpenSSH/Node PQC patches",
          "x-payment-info": {
            payable: true,
            amountUsd: PRICING.cbomUsd,
            network: "eip155:8453",
            asset: BASE_USDC_ADDRESS,
            payTo: PAY_TO_ADDRESS,
          },
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    text: { type: "string" },
                    domain: { type: "string" },
                    target: { type: "string" },
                  },
                },
                example: { text: "ssl_protocols TLSv1.2; ssl_ecdh_curve prime256v1;", domain: "api.example.com" },
              },
            },
          },
          responses: {
            200: { description: "CycloneDX 1.6 CBOM + patches", content: { "application/json": { example: cbomSample } } },
            402: { description: "Payment Required (x402 Base USDC)" },
          },
        },
      },
      "/api/pqc/tco": {
        post: {
          summary: "Calculate PQC migration savings vs Venafi/Keyfactor/SandboxAQ",
          "x-payment-info": {
            payable: true,
            amountUsd: PRICING.tcoUsd,
            network: "eip155:8453",
            asset: BASE_USDC_ADDRESS,
            payTo: PAY_TO_ADDRESS,
          },
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    reposCount: { type: "number" },
                    endpointsCount: { type: "number" },
                    vendorMonthlyUsd: { type: "number" },
                  },
                },
                example: { reposCount: 18, endpointsCount: 25, vendorMonthlyUsd: 3500 },
              },
            },
          },
          responses: {
            200: { description: "PQC TCO report", content: { "application/json": { example: tcoSample } } },
            402: { description: "Payment Required (x402 Base USDC)" },
          },
        },
      },
      "/api/pqc/fixtures": {
        get: {
          summary: "Fetch calibrated PQC vulnerable & CNSA 2.0 compliant fixtures",
          "x-payment-info": {
            payable: true,
            amountUsd: PRICING.fixturesUsd,
            network: "eip155:8453",
            asset: BASE_USDC_ADDRESS,
            payTo: PAY_TO_ADDRESS,
          },
          parameters: [{ name: "scenario", in: "query", required: false, schema: { type: "string", default: "all" } }],
          responses: {
            200: { description: "Calibrated fixture pack" },
            402: { description: "Payment Required (x402 Base USDC)" },
          },
        },
      },
    },
  };
}

export function buildLlmsTxt(baseUrl = CANONICAL_URL) {
  return `# ${SERVICE_NAME}
> Zero-dependency Post-Quantum Cryptography (NIST IR 8547 / CNSA 2.0) readiness auditor, live TLS X25519MLKEM768 hybrid KEX probe, and CycloneDX 1.6 CBOM generator.

- Home & Interactive Auditor: ${baseUrl}/
- Remote MCP (Streamable HTTP): ${baseUrl}/mcp
- x402 Catalog: ${baseUrl}/.well-known/x402.json
- OpenAPI 3.1: ${baseUrl}/openapi.json
- Shareable Report: ${baseUrl}/report?scenario=legacy_tls_rsa_jwt
- Paid x402 Endpoints (Base USDC -> ${PAY_TO_ADDRESS}):
  - POST ${baseUrl}/api/pqc/audit ($0.01)
  - POST ${baseUrl}/api/pqc/cbom ($0.01)
  - POST ${baseUrl}/api/pqc/tco ($0.01)
  - GET ${baseUrl}/api/pqc/fixtures ($0.01)
- $19 MIT PQC Migration Kit: ${baseUrl}/#kit-checkout
- Sovereign AI All-119-Kit Bundle ($59): ${HUB_URL}/
- Guides:
${PQCGUARD_GUIDES.map((g) => `  - ${baseUrl}/guides/${g.slug} — ${g.title}`).join("\n")}
`;
}
