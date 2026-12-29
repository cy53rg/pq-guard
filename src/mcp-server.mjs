// Zero-dependency MCP JSON-RPC 2.0 stdio server for @meshfront/pq-guard.

import readline from "node:readline";
import { checkPqPayloadBudget } from "./crypto.mjs";
import { generateCbom, scanRepository } from "./scanner.mjs";
import { auditLocalSsh } from "./ssh-audit.mjs";
import { auditTlsEndpoint } from "./tls-audit.mjs";
import { evaluateWeb3PqReadiness } from "./web3-readiness.mjs";

const SERVER_INFO = {
  name: "meshfront-pq-guard-mcp",
  version: "0.1.0",
};

const TOOLS = [
  {
    name: "pq_scan_repo",
    description:
      "Scans a local repository for quantum-vulnerable, broken (SHA-1, MD5, weak RSA <= 2048-bit, TLS < 1.3), and post-quantum cryptographic assets, returning a deterministic PASS/WARN/FAIL score and findings.",
    inputSchema: {
      type: "object",
      properties: {
        directory: { type: "string", description: "Path to the repository directory to scan" },
        includeTests: { type: "boolean", default: false },
      },
      required: ["directory"],
    },
  },
  {
    name: "pq_generate_cbom",
    description:
      "Generates a CycloneDX 1.6 Cryptographic Bill of Materials (CBOM) JSON document from a local repository scan.",
    inputSchema: {
      type: "object",
      properties: {
        directory: { type: "string", description: "Path to the repository directory to scan" },
        name: { type: "string", description: "Optional component name override" },
        version: { type: "string", description: "Optional component version override" },
      },
      required: ["directory"],
    },
  },
  {
    name: "pq_audit_tls",
    description:
      "Performs a live TLS handshake against a hostname and inspects whether TLS 1.3 negotiated a post-quantum hybrid key exchange group such as X25519MLKEM768.",
    inputSchema: {
      type: "object",
      properties: {
        host: { type: "string", description: "Hostname to audit (e.g. cloudflare.com)" },
        port: { type: "integer", default: 443 },
        timeoutMs: { type: "integer", default: 8000 },
      },
      required: ["host"],
    },
  },
  {
    name: "pq_audit_ssh",
    description:
      "Audits the local OpenSSH client version and key-exchange algorithms for mlkem768x25519-sha256 or sntrup761x25519-sha512 support.",
    inputSchema: {
      type: "object",
      properties: {},
    },
  },
  {
    name: "pq_web3_readiness",
    description:
      "Evaluates post-quantum readiness for EVM, Solana, Starknet, Stellar, or Cardano accounts and contracts, returning a PASS/WARN/FAIL verdict and migration roadmap.",
    inputSchema: {
      type: "object",
      properties: {
        address: { type: "string" },
        chain: { type: "string", default: "ethereum-mainnet" },
        chainFamily: { type: "string", enum: ["evm", "solana", "starknet", "stellar", "cardano"] },
        outboundTxCount: { type: "integer", minimum: 0, default: 0 },
        isSmartAccount: { type: "boolean" },
        staticUpgradeAdmin: { type: "boolean", default: false },
        hardcodedEcrecoverOrBn254: { type: "boolean", default: false },
        hasHybridReceipts: { type: "boolean", default: false },
        hasCbom: { type: "boolean", default: false },
        tlsHybridKex: { type: "boolean", default: false },
      },
    },
  },
  {
    name: "pq_check_payload_budget",
    description:
      "Checks whether a JSON or string cryptographic envelope fits inside browser cookie (4 KB), HTTP header (8 KB), Cardano transaction (16 KB), and custom byte budgets.",
    inputSchema: {
      type: "object",
      properties: {
        payload: { description: "String or JSON envelope to measure" },
        maxBytes: { type: "integer", default: 8192 },
      },
      required: ["payload"],
    },
  },
];

async function handleToolCall(name, args = {}, deps = {}) {
  switch (name) {
    case "pq_scan_repo":
      return scanRepository(args.directory, { includeTests: args.includeTests });
    case "pq_generate_cbom": {
      const scan = scanRepository(args.directory, { includeTests: args.includeTests });
      return generateCbom(scan, { name: args.name, version: args.version });
    }
    case "pq_audit_tls":
      return await (deps.auditTls || auditTlsEndpoint)(args.host, {
        port: args.port,
        timeoutMs: args.timeoutMs,
      });
    case "pq_audit_ssh":
      return (deps.auditSsh || auditLocalSsh)();
    case "pq_web3_readiness":
      return evaluateWeb3PqReadiness(args);
    case "pq_check_payload_budget":
      return checkPqPayloadBudget(args.payload, args.maxBytes);
    default:
      throw new Error(`Unknown tool: ${name}`);
  }
}

export async function handleJsonRpcMessage(req, deps = {}) {
  if (!req || req.jsonrpc !== "2.0") return null;
  const { id, method, params } = req;

  if (method === "notifications/initialized" || id === undefined) {
    return null;
  }

  try {
    if (method === "initialize") {
      return {
        jsonrpc: "2.0",
        id,
        result: {
          protocolVersion: "2024-11-05",
          capabilities: { tools: {} },
          serverInfo: SERVER_INFO,
        },
      };
    }
    if (method === "tools/list") {
      return { jsonrpc: "2.0", id, result: { tools: TOOLS } };
    }
    if (method === "tools/call") {
      const output = await handleToolCall(params?.name, params?.arguments || {}, deps);
      return {
        jsonrpc: "2.0",
        id,
        result: {
          content: [{ type: "text", text: JSON.stringify(output, null, 2) }],
          isError: output?.pqReadiness === "FAIL",
        },
      };
    }
    return {
      jsonrpc: "2.0",
      id,
      error: { code: -32601, message: `Method not found: ${method}` },
    };
  } catch (err) {
    return {
      jsonrpc: "2.0",
      id,
      error: { code: -32000, message: err instanceof Error ? err.message : String(err) },
    };
  }
}

export function startStdioMcpServer(deps = {}) {
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.on("line", async (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    try {
      const req = JSON.parse(trimmed);
      const res = await handleJsonRpcMessage(req, deps);
      if (res) {
        process.stdout.write(JSON.stringify(res) + "\n");
      }
    } catch {
      process.stdout.write(
        JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } }) + "\n"
      );
    }
  });
}
