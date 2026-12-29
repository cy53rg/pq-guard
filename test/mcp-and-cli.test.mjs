import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import path from "node:path";
import test from "node:test";
import { handleJsonRpcMessage } from "../src/mcp-server.mjs";

const CLI = path.resolve(process.cwd(), "bin/pq-guard.mjs");

test("MCP server handles initialize, tools/list (6 tools), and tools/call", async () => {
  const init = await handleJsonRpcMessage({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} });
  assert.equal(init.result.serverInfo.name, "meshfront-pq-guard-mcp");

  const list = await handleJsonRpcMessage({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} });
  const names = list.result.tools.map((t) => t.name).sort();
  assert.deepEqual(names, [
    "pq_audit_ssh",
    "pq_audit_tls",
    "pq_check_payload_budget",
    "pq_generate_cbom",
    "pq_scan_repo",
    "pq_web3_readiness",
  ]);

  const budgetCall = await handleJsonRpcMessage({
    jsonrpc: "2.0",
    id: 3,
    method: "tools/call",
    params: {
      name: "pq_check_payload_budget",
      arguments: { payload: "x".repeat(4500), maxBytes: 8192 },
    },
  });
  const budgetData = JSON.parse(budgetCall.result.content[0].text);
  assert.equal(budgetData.fitsCookie, false);
  assert.equal(budgetData.fitsHttpHeader, true);
  assert.equal(budgetData.withinBudget, true);

  const web3Call = await handleJsonRpcMessage({
    jsonrpc: "2.0",
    id: 4,
    method: "tools/call",
    params: {
      name: "pq_web3_readiness",
      arguments: {
        chain: "starknet-mainnet",
        hasHybridReceipts: true,
        hasCbom: true,
        tlsHybridKex: true,
      },
    },
  });
  const web3Data = JSON.parse(web3Call.result.content[0].text);
  assert.equal(web3Data.pqReadiness, "PASS");

  const tlsCall = await handleJsonRpcMessage(
    {
      jsonrpc: "2.0",
      id: 5,
      method: "tools/call",
      params: { name: "pq_audit_tls", arguments: { host: "mock.local" } },
    },
    {
      auditTls: async (host) => ({ host, pqReadiness: "PASS", keyExchangeGroup: "X25519MLKEM768" }),
    }
  );
  const tlsData = JSON.parse(tlsCall.result.content[0].text);
  assert.equal(tlsData.pqReadiness, "PASS");
});

test("CLI capabilities and web3 commands execute cleanly", () => {
  const cap = spawnSync(process.execPath, [CLI, "capabilities"], { encoding: "utf8" });
  assert.equal(cap.status, 0);
  const capJson = JSON.parse(cap.stdout);
  assert.equal(capJson.wotsSha256, true);

  const web3 = spawnSync(
    process.execPath,
    [CLI, "web3", "--chain", "celo-mainnet", "--smart-account", "--hybrid-receipts", "--cbom", "--tls-hybrid"],
    { encoding: "utf8" }
  );
  assert.equal(web3.status, 0);
  assert.equal(JSON.parse(web3.stdout).pqReadiness, "PASS");
});
