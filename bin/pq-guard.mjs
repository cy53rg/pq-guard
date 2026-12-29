#!/usr/bin/env node
// Zero-dependency CLI for @meshfront/pq-guard.

import fs from "node:fs";
import path from "node:path";
import {
  auditLocalSsh,
  auditTlsEndpoint,
  detectPqCapabilities,
  evaluateWeb3PqReadiness,
  generateCbom,
  scanRepository,
  startStdioMcpServer,
  toSarif,
} from "../src/index.mjs";

function printHelp() {
  console.log(`pq-guard - Zero-dependency Post-Quantum Cryptography (PQC) CLI & MCP server

Usage:
  pq-guard capabilities
  pq-guard scan [dir] [--include-tests] [--format json|sarif] [--out file] [--fail-on fail|warn|never]
  pq-guard cbom [dir] [--out cbom.json] [--name pkg-name]
  pq-guard tls <host> [--port 443]
  pq-guard ssh
  pq-guard web3 --chain <name> [--outbound-tx N] [--smart-account] [--static-admin] [--hybrid-receipts] [--cbom] [--tls-hybrid]
  pq-guard mcp
  pq-guard --help
`);
}

function getFlagValue(args, flag, fallback) {
  const idx = args.indexOf(flag);
  if (idx !== -1 && idx + 1 < args.length) return args[idx + 1];
  return fallback;
}

async function main() {
  const args = process.argv.slice(2);
  const cmd = args[0] || "--help";

  if (cmd === "--help" || cmd === "-h" || cmd === "help") {
    printHelp();
    return;
  }

  if (cmd === "capabilities") {
    console.log(JSON.stringify(detectPqCapabilities(), null, 2));
    return;
  }

  if (cmd === "scan") {
    const dir = args[1] && !args[1].startsWith("--") ? args[1] : ".";
    const format = String(getFlagValue(args, "--format", "json")).toLowerCase();
    const outPath = getFlagValue(args, "--out", null);
    const failOn = String(getFlagValue(args, "--fail-on", "fail")).toLowerCase();
    if (format !== "json" && format !== "sarif") {
      console.error(`Unsupported format: ${format}. Use json or sarif.`);
      process.exit(1);
    }
    if (failOn !== "fail" && failOn !== "warn" && failOn !== "never") {
      console.error(`Unsupported --fail-on value: ${failOn}. Use fail, warn, or never.`);
      process.exit(1);
    }
    const result = scanRepository(dir, { includeTests: args.includes("--include-tests") });
    const payload = format === "sarif" ? toSarif(result) : result;
    const output = JSON.stringify(payload, null, 2) + "\n";
    if (outPath) {
      const target = path.resolve(outPath);
      fs.mkdirSync(path.dirname(target), { recursive: true });
      fs.writeFileSync(target, output, "utf8");
      console.log(`Wrote ${format.toUpperCase()} scan report (readiness=${result.pqReadiness}, score=${result.score}) to ${target}`);
    } else {
      process.stdout.write(output);
    }
    const shouldFail =
      (failOn === "fail" && result.pqReadiness === "FAIL") ||
      (failOn === "warn" && (result.pqReadiness === "FAIL" || result.pqReadiness === "WARN"));
    if (shouldFail) process.exit(1);
    return;
  }

  if (cmd === "cbom") {
    const dir = args[1] && !args[1].startsWith("--") ? args[1] : ".";
    const outPath = getFlagValue(args, "--out", null);
    const name = getFlagValue(args, "--name", undefined);
    const scan = scanRepository(dir, { includeTests: args.includes("--include-tests") });
    const cbom = generateCbom(scan, { name });
    const json = JSON.stringify(cbom, null, 2) + "\n";
    if (outPath) {
      const target = path.resolve(outPath);
      fs.writeFileSync(target, json, "utf8");
      console.log(`Wrote CycloneDX 1.6 CBOM (${cbom.components.length} components) to ${target}`);
    } else {
      process.stdout.write(json);
    }
    return;
  }

  if (cmd === "tls") {
    const host = args[1];
    if (!host || host.startsWith("--")) {
      console.error("Usage: pq-guard tls <host> [--port 443]");
      process.exit(1);
    }
    const port = Number(getFlagValue(args, "--port", "443"));
    const result = await auditTlsEndpoint(host, { port });
    console.log(JSON.stringify(result, null, 2));
    if (result.pqReadiness === "FAIL") process.exit(1);
    return;
  }

  if (cmd === "ssh") {
    console.log(JSON.stringify(auditLocalSsh(), null, 2));
    return;
  }

  if (cmd === "web3") {
    const chain = getFlagValue(args, "--chain", "ethereum-mainnet");
    const outboundTxCount = Number(getFlagValue(args, "--outbound-tx", "0"));
    const result = evaluateWeb3PqReadiness({
      chain,
      outboundTxCount,
      isSmartAccount: args.includes("--smart-account") ? true : undefined,
      staticUpgradeAdmin: args.includes("--static-admin"),
      hardcodedEcrecoverOrBn254: args.includes("--hardcoded-classical"),
      hasHybridReceipts: args.includes("--hybrid-receipts"),
      hasCbom: args.includes("--cbom"),
      tlsHybridKex: args.includes("--tls-hybrid"),
    });
    console.log(JSON.stringify(result, null, 2));
    if (result.pqReadiness === "FAIL") process.exit(1);
    return;
  }

  if (cmd === "mcp") {
    startStdioMcpServer();
    return;
  }

  console.error(`Unknown command: ${cmd}`);
  printHelp();
  process.exit(1);
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
});
