import assert from "node:assert/strict";
import test from "node:test";
import { parseSshAuditOutput } from "../src/ssh-audit.mjs";
import { auditTlsEndpoint, classifyTlsResult } from "../src/tls-audit.mjs";
import { evaluateWeb3PqReadiness, inferChainFamily } from "../src/web3-readiness.mjs";

test("classifyTlsResult handles X25519MLKEM768 PASS, classical WARN, and TLS 1.2 FAIL", () => {
  const pass = classifyTlsResult({
    host: "cloudflare.com",
    port: 443,
    protocol: "TLSv1.3",
    cipher: { standardName: "TLS_AES_256_GCM_SHA384" },
    ephemeralKeyInfo: { type: "TLSGroup", name: "X25519MLKEM768" },
  });
  assert.equal(pass.pqReadiness, "PASS");
  assert.equal(pass.pqHybridKex, true);

  const warn = classifyTlsResult({
    host: "example.org",
    port: 443,
    protocol: "TLSv1.3",
    cipher: { standardName: "TLS_AES_256_GCM_SHA384" },
    ephemeralKeyInfo: { type: "ECDH", name: "X25519" },
  });
  assert.equal(warn.pqReadiness, "WARN");
  assert.equal(warn.hndlRisk, "HIGH");

  const fail = classifyTlsResult({
    host: "legacy.example",
    port: 443,
    protocol: "TLSv1.2",
    cipher: { standardName: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384" },
    ephemeralKeyInfo: { name: "P-256" },
  });
  assert.equal(fail.pqReadiness, "FAIL");
});

test("auditTlsEndpoint works with injected mock socket", async () => {
  const mockConnect = (_opts, onConnect) => {
    const sock = {
      getProtocol: () => "TLSv1.3",
      getCipher: () => ({ standardName: "TLS_AES_256_GCM_SHA384" }),
      getEphemeralKeyInfo: () => ({ type: "TLSGroup", name: "X25519MLKEM768" }),
      getPeerCertificate: () => ({ valid_to: "Dec 31 23:59:59 2027 GMT" }),
      end: () => {},
      destroy: () => {},
      on: () => {},
    };
    setImmediate(onConnect);
    return sock;
  };
  const res = await auditTlsEndpoint("mock.local", { connectImpl: mockConnect });
  assert.equal(res.pqReadiness, "PASS");
  assert.equal(res.keyExchangeGroup, "X25519MLKEM768");
});

test("parseSshAuditOutput classifies OpenSSH 9.9+, interim sntrup, and classical 9.5p2", () => {
  const modern = parseSshAuditOutput(
    "OpenSSH_9.9p1, OpenSSL 3.5.0",
    "mlkem768x25519-sha256\nsntrup761x25519-sha512@openssh.com\ncurve25519-sha256"
  );
  assert.equal(modern.pqReadiness, "PASS");
  assert.equal(modern.supportsMlKem768X25519, true);

  const interim = parseSshAuditOutput(
    "OpenSSH_9.6p1",
    "sntrup761x25519-sha512@openssh.com\ncurve25519-sha256"
  );
  assert.equal(interim.pqReadiness, "WARN");
  assert.equal(interim.supportsSntrup761X25519, true);

  const classical = parseSshAuditOutput(
    "OpenSSH_for_Windows_9.5p2, LibreSSL 3.8.2",
    "curve25519-sha256\ncurve25519-sha256@libssh.org"
  );
  assert.equal(classical.pqReadiness, "WARN");
  assert.equal(classical.supportsMlKem768X25519, false);
});

test("evaluateWeb3PqReadiness handles EVM, Solana, Starknet, Stellar, and Cardano accurately", () => {
  assert.equal(inferChainFamily("celo-mainnet"), "evm");
  assert.equal(inferChainFamily("solana-mainnet"), "solana");
  assert.equal(inferChainFamily("starknet-mainnet"), "starknet");
  assert.equal(inferChainFamily("stellar-mainnet"), "stellar");
  assert.equal(inferChainFamily("cardano-mainnet"), "cardano");

  const evmFail = evaluateWeb3PqReadiness({ chain: "base-mainnet", outboundTxCount: 10 });
  assert.equal(evmFail.pqReadiness, "FAIL");
  assert.ok(evmFail.findings.some((f) => f.code === "EXPOSED_CLASSICAL_PUBLIC_KEY"));

  const solWarn = evaluateWeb3PqReadiness({ chain: "solana-mainnet", outboundTxCount: 0, hasCbom: true, tlsHybridKex: true });
  assert.equal(solWarn.pqReadiness, "WARN");
  assert.ok(solWarn.findings.some((f) => f.code === "EXPOSED_ED25519_PUBLIC_KEY"));

  const snPass = evaluateWeb3PqReadiness({ chain: "starknet-mainnet", hasHybridReceipts: true, hasCbom: true, tlsHybridKex: true });
  assert.equal(snPass.pqReadiness, "PASS");

  const adaFail = evaluateWeb3PqReadiness({ chain: "cardano-mainnet", outboundTxCount: 4, staticUpgradeAdmin: true });
  assert.equal(adaFail.pqReadiness, "FAIL");
  assert.ok(adaFail.findings.some((f) => f.code === "STATIC_UPGRADE_ADMIN"));

  const xlmPass = evaluateWeb3PqReadiness({ chain: "stellar-mainnet", isSmartAccount: true, hasHybridReceipts: true, hasCbom: true, tlsHybridKex: true });
  assert.equal(xlmPass.pqReadiness, "PASS");
});
