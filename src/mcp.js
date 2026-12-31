import { CANONICAL_URL, PRICING, SERVICE_ID, SERVICE_NAME, SERVICE_VERSION } from "./config.js";
import {
  SAMPLE_VULNERABLE_ARTIFACT,
  auditCryptoArtifacts,
  calculatePqcTco,
  generateCbomAndMigration,
  getSampleAudit,
  probeLiveTls,
} from "./pqcEngine.js";
import { buildPaymentRequiredBody, extractPaymentHeader, verifyAndSettleX402 } from "./x402.js";

const TOOL_LIST = [
  {
    name: "audit_pqc_readiness",
    description:
      "Audit source code, Nginx/OpenSSH configs, or dependency manifests across 10 deterministic NIST IR 8547 / CNSA 2.0 rules (PQC-01..PQC-10), or pass url to probe live TLS 1.3 X25519MLKEM768 hybrid key exchange.",
    annotations: {
      title: "PQC Readiness & Live TLS Hybrid KEX Auditor",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        text: { type: "string", maxLength: 262144, description: "Config or code snippet to scan" },
        url: { type: "string", format: "uri", description: "Optional public https:// URL for live TLS hybrid probe" },
        filename: { type: "string", description: "Optional filename context (e.g. nginx.conf)" },
        scenario: { type: "string", description: "Optional calibrated scenario ID" },
      },
    },
  },
  {
    name: "generate_pqc_cbom",
    description:
      "Generate a CycloneDX 1.6 Cryptography Bill of Materials (CBOM) JSON inventory plus ready-to-paste Nginx X25519MLKEM768, OpenSSH 10 mlkem768x25519-sha256, and Node.js crypto-agility patches.",
    annotations: {
      title: "CycloneDX 1.6 CBOM & PQC Patch Generator",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        text: { type: "string", maxLength: 262144, description: "Artifact or manifest text" },
        domain: { type: "string", description: "Domain name for Nginx TLS 1.3 hybrid snippet" },
        target: { type: "string", description: "Application or service component name" },
      },
    },
  },
  {
    name: "calculate_pqc_tco",
    description:
      "Calculate annual PQC discovery and migration savings compared with Venafi/Keyfactor/SandboxAQ ($2,500-$6,000/mo) and manual engineering hours.",
    annotations: {
      title: "PQC Migration TCO & Savings Calculator",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        reposCount: { type: "number", minimum: 1 },
        endpointsCount: { type: "number", minimum: 1 },
        engineersCount: { type: "number", minimum: 1 },
        vendorMonthlyUsd: { type: "number", minimum: 0 },
      },
    },
  },
  {
    name: "get_pqcguard_health",
    description: "Return PQCGuard x402 service metadata, Base USDC settlement address, and rule coverage.",
    annotations: {
      title: "PQCGuard Service Health",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {},
    },
  },
];

export const MCP_TOOLS = TOOL_LIST;

function jsonRpcResult(id, result) {
  return { jsonrpc: "2.0", id, result };
}

function jsonRpcError(id, code, message, data) {
  return { jsonrpc: "2.0", id, error: data ? { code, message, data } : { code, message } };
}

export async function handleMcpRequest(rpc, req = null, deps = {}) {
  if (!rpc || typeof rpc !== "object") {
    return jsonRpcError(null, -32600, "Invalid JSON-RPC payload");
  }
  const { id = null, method, params = {} } = rpc;

  if (method === "notifications/initialized" || method === "notifications/cancelled") {
    return null;
  }

  if (method === "initialize") {
    const requestedVersion = params?.protocolVersion || "2025-03-26";
    return jsonRpcResult(id, {
      protocolVersion: requestedVersion,
      capabilities: { tools: { listChanged: false } },
      serverInfo: {
        name: SERVICE_ID,
        title: SERVICE_NAME,
        version: SERVICE_VERSION,
      },
    });
  }

  if (method === "ping") {
    return jsonRpcResult(id, {});
  }

  if (method === "tools/list") {
    return jsonRpcResult(id, { tools: TOOL_LIST });
  }

  if (method === "tools/call") {
    const toolName = params?.name;
    const args = params?.arguments || {};

    if (toolName === "get_pqcguard_health") {
      return jsonRpcResult(id, {
        content: [
          {
            type: "text",
            text: JSON.stringify({ ok: true, service: SERVICE_NAME, version: SERVICE_VERSION, pricing: PRICING }, null, 2),
          },
        ],
      });
    }

    if (toolName === "calculate_pqc_tco") {
      const out = calculatePqcTco(args);
      return jsonRpcResult(id, { content: [{ type: "text", text: JSON.stringify(out, null, 2) }] });
    }

    if (toolName === "audit_pqc_readiness") {
      let out;
      if (args.url) {
        out = await probeLiveTls(args.url, deps);
      } else if (args.text) {
        out = auditCryptoArtifacts({ text: args.text, filename: args.filename || "artifact.conf" });
      } else {
        out = getSampleAudit(args.scenario || "legacy_tls_rsa_jwt");
      }
      return jsonRpcResult(id, { content: [{ type: "text", text: JSON.stringify(out, null, 2) }] });
    }

    if (toolName === "generate_pqc_cbom") {
      const paymentHeader = req ? extractPaymentHeader(req) : { raw: "local-stdio" };
      if (req && !paymentHeader && !args.freePreview) {
        const payBody = buildPaymentRequiredBody({
          amountAtomic: PRICING.cbomAtomic,
          resourceUrl: `${CANONICAL_URL}/api/pqc/cbom`,
          description: "CycloneDX 1.6 CBOM & PQC Hybrid Migration Generator ($0.01 Base USDC)",
        });
        return jsonRpcResult(id, {
          isError: true,
          content: [{ type: "text", text: JSON.stringify(payBody, null, 2) }],
        });
      }
      if (req && paymentHeader) {
        const settle = await verifyAndSettleX402({
          req,
          amountAtomic: PRICING.cbomAtomic,
          resourceUrl: `${CANONICAL_URL}/api/pqc/cbom`,
          description: "CycloneDX 1.6 CBOM & PQC Hybrid Migration Generator ($0.01 Base USDC)",
          fetchFn: deps.fetchFn,
        });
        if (!settle.paid) {
          return jsonRpcResult(id, {
            isError: true,
            content: [{ type: "text", text: JSON.stringify({ error: settle.reason }, null, 2) }],
          });
        }
      }
      const out = generateCbomAndMigration({
        text: args.text || SAMPLE_VULNERABLE_ARTIFACT,
        domain: args.domain || "api.example.com",
        target: args.target || "service",
      });
      return jsonRpcResult(id, { content: [{ type: "text", text: JSON.stringify(out, null, 2) }] });
    }

    return jsonRpcError(id, -32601, `Unknown tool: ${toolName}`);
  }

  return jsonRpcError(id, -32601, `Method not found: ${method}`);
}
