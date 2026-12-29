// Multi-chain Web3 Post-Quantum Readiness Scorer for @meshfront/pq-guard.

const MIGRATION_MILESTONES = {
  euPqcRoadmap: {
    inventoryAndPilots: "2026-12-31",
    highRiskCutover: "2030-12-31",
    fullTransition: "2035-12-31",
  },
  cloudflareTarget: "2027",
  usCnsa2: "accelerated pure-PQ transition",
};

export function inferChainFamily(chain = "ethereum-mainnet") {
  const c = String(chain).toLowerCase();
  if (c.includes("solana") || c === "sol") return "solana";
  if (c.includes("starknet")) return "starknet";
  if (c.includes("stellar") || c.includes("soroban")) return "stellar";
  if (c.includes("cardano") || c.includes("ada")) return "cardano";
  return "evm";
}

export function evaluateWeb3PqReadiness(input = {}) {
  const chain = input.chain || "ethereum-mainnet";
  const chainFamily = input.chainFamily || inferChainFamily(chain);
  const outboundTxCount = Number(input.outboundTxCount || 0);
  const isSmartAccount =
    input.isSmartAccount === undefined ? chainFamily === "starknet" : Boolean(input.isSmartAccount);
  const staticUpgradeAdmin = Boolean(input.staticUpgradeAdmin);
  const hardcodedClassicalPrimitive = Boolean(input.hardcodedEcrecoverOrBn254);
  const hasHybridReceipts = Boolean(input.hasHybridReceipts);
  const hasCbom = Boolean(input.hasCbom);
  const tlsHybridKex = Boolean(input.tlsHybridKex);

  const findings = [];
  const recommendations = [];
  let score = 40;

  if (isSmartAccount) {
    score += 20;
    if (chainFamily === "starknet") {
      recommendations.push(
        "STARK validity proofs are hash-based and quantum-resistant; keep __validate__ upgradable to ML-DSA/WOTS+/Falcon."
      );
    }
  } else if (chainFamily === "solana" || chainFamily === "stellar") {
    score -= outboundTxCount > 0 ? 25 : 10;
    findings.push({
      severity: !hasHybridReceipts && outboundTxCount > 0 ? "error" : "warn",
      code: "EXPOSED_ED25519_PUBLIC_KEY",
      message: `${chainFamily} address on ${chain} encodes a raw Ed25519 public key (outbound tx count: ${outboundTxCount}).`,
    });
    recommendations.push(
      chainFamily === "solana"
        ? "Move treasuries to a Winternitz/hash-based vault PDA and rotate BPF Loader upgrade authorities."
        : "Use Soroban smart-account/multi-sig rotation and prepare custom account PQ auth."
    );
  } else if (chainFamily === "cardano") {
    score -= outboundTxCount > 0 ? 25 : 10;
    findings.push({
      severity: !hasHybridReceipts && outboundTxCount > 0 ? "error" : "warn",
      code: "EXPOSED_ED25519_PUBLIC_KEY",
      message: `Cardano key credential on ${chain} uses classical Ed25519 (outbound tx count: ${outboundTxCount}).`,
    });
    recommendations.push(
      "Plan key rotation and keep PQ witness payloads inside Cardano's 16,384-byte transaction limit (or anchor SHA3-256 commitments)."
    );
  } else if (outboundTxCount > 0) {
    score -= 25;
    findings.push({
      severity: hasHybridReceipts ? "warn" : "error",
      code: "EXPOSED_CLASSICAL_PUBLIC_KEY",
      message: `EVM EOA on ${chain} has ${outboundTxCount} outbound tx(s), exposing its raw secp256k1 public key on-chain.`,
    });
    recommendations.push(
      "Migrate high-value funds and authority to an ERC-4337 smart account with rotatable validators."
    );
  } else {
    score += 10;
    recommendations.push(
      "Avoid indefinite EOA reuse; prepare ERC-4337 and EIP-7932 migration before quantum threats mature."
    );
  }

  if (staticUpgradeAdmin) {
    score -= 30;
    findings.push({
      severity: "error",
      code: "STATIC_UPGRADE_ADMIN",
      message: "Non-rotatable static upgrade/admin authority detected.",
    });
    recommendations.push("Replace static admin keys with a rotatable multisig or timelocked governance module.");
  }

  if (hardcodedClassicalPrimitive) {
    score -= 15;
    findings.push({
      severity: hasHybridReceipts ? "warn" : "error",
      code: chainFamily === "starknet" ? "RIGID_STARK_CURVE_SIGNER" : "HARDCODED_CLASSICAL_PRIMITIVE",
      message: "Hardcoded classical signature/pairing dependency lacks cryptographic agility.",
    });
    recommendations.push(
      "Abstract verification toward agile interfaces (EIP-7932 / EIP-8051 ML-DSA / WOTS+ hash-based fallbacks)."
    );
  }

  if (hasHybridReceipts) {
    score += 20;
  } else {
    findings.push({
      severity: "warn",
      code: "MISSING_HYBRID_RECEIPTS",
      message: "Off-chain receipts/attestations are not dual-signed with a post-quantum scheme.",
    });
    recommendations.push("Enable hybrid Ed25519+ML-DSA-65 or Ed25519+WOTS+-SHA256 envelopes with SHA3-256 commitments.");
  }

  if (hasCbom) {
    score += 10;
  } else {
    findings.push({
      severity: "warn",
      code: "MISSING_CBOM",
      message: "No CycloneDX 1.6 cbom.json inventory reported.",
    });
    recommendations.push("Generate and maintain cbom.json with `pq-guard cbom . --out cbom.json`.");
  }

  if (tlsHybridKex) {
    score += 10;
  } else {
    findings.push({
      severity: "warn",
      code: "TLS_CLASSICAL_ONLY",
      message: "TLS 1.3 hybrid key exchange (X25519MLKEM768) is not confirmed.",
    });
    recommendations.push("Enable TLS 1.3 X25519MLKEM768 (RFC 10024) on APIs and edge proxies.");
  }

  score = Math.max(0, Math.min(100, score));
  const hasErrors = findings.some((f) => f.severity === "error");
  const pqReadiness = hasErrors ? "FAIL" : score >= 80 ? "PASS" : "WARN";

  return {
    address: input.address || null,
    chain,
    chainFamily,
    score,
    pqReadiness,
    findings,
    recommendations,
    milestones: MIGRATION_MILESTONES,
  };
}
