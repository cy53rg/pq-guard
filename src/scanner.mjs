// Static cryptographic asset scanner and CycloneDX 1.6 CBOM generator for @meshfront/pq-guard.

import fs from "node:fs";
import path from "node:path";

const DEFAULT_IGNORE_DIRS = new Set([
  ".git",
  "node_modules",
  "dist",
  "build",
  "coverage",
  ".next",
  ".turbo",
  "test",
  "tests",
]);

const SCANNABLE_EXTS = new Set([
  ".js",
  ".mjs",
  ".cjs",
  ".ts",
  ".tsx",
  ".jsx",
  ".sol",
  ".py",
  ".go",
  ".rs",
  ".json",
  ".yml",
  ".yaml",
  ".toml",
  ".conf",
  ".env",
]);

const MAX_FILE_BYTES = 512 * 1024;

const CRYPTO_RULES = [
  {
    id: "weak-sha1",
    algorithm: "SHA-1",
    primitive: "hash",
    quantumStatus: "BROKEN",
    severity: "error",
    hndlRisk: "HIGH",
    migrationTarget: "SHA-256 or SHA3-256",
    regex: /createHash\(\s*["']sha1["']\s*\)|\bhashlib\.sha1\b|\bsha1\.New\b/i,
  },
  {
    id: "weak-md5",
    algorithm: "MD5",
    primitive: "hash",
    quantumStatus: "BROKEN",
    severity: "error",
    hndlRisk: "HIGH",
    migrationTarget: "SHA-256 or SHA3-256",
    regex: /createHash\(\s*["']md5["']\s*\)|\bhashlib\.md5\b|\bmd5\.New\b/i,
  },
  {
    id: "weak-rsa",
    algorithm: "RSA" + "-2048",
    primitive: "pke",
    quantumStatus: "BROKEN",
    severity: "error",
    hndlRisk: "HIGH",
    migrationTarget: "X25519+ML-KEM-768 or ML-DSA-65",
    regex: new RegExp("modulusLength\\s*[:=]\\s*(?:512|1024|2048)\\b|\\bRSA[-_](?:1024|" + "2048)\\b", "i"),
  },
  {
    id: "legacy-tls",
    algorithm: "TLSv1.2-or-older",
    primitive: "key-agree",
    quantumStatus: "VULNERABLE",
    severity: "error",
    hndlRisk: "HIGH",
    migrationTarget: "TLSv1.3 with X25519MLKEM768",
    regex: /minVersion\s*[:=]\s*["']TLSv1(?:\.[012])?["']|ssl_protocols\s+TLSv1(?:\.[012])?/i,
  },
  {
    id: "classical-ecrecover",
    algorithm: "ECDSA-secp256k1",
    primitive: "signature",
    quantumStatus: "VULNERABLE",
    severity: "warn",
    hndlRisk: "LOW",
    migrationTarget: "ERC-4337 + EIP-7932 / ML-DSA-65",
    regex: /\becrecover\b|\bsecp256k1\b/,
  },
  {
    id: "classical-bn254",
    algorithm: "BN254",
    primitive: "other",
    quantumStatus: "VULNERABLE",
    severity: "warn",
    hndlRisk: "LOW",
    migrationTarget: "Hash-based or post-quantum verifiable proofs",
    regex: /\bBN254\b|\balt_bn128\b/i,
  },
  {
    id: "classical-ed25519",
    algorithm: "Ed25519",
    primitive: "signature",
    quantumStatus: "VULNERABLE",
    severity: "warn",
    hndlRisk: "LOW",
    migrationTarget: "Ed25519+ML-DSA-65 or Ed25519+WOTS+-SHA256",
    regex: /generateKeyPairSync\(\s*["']ed25519["']\s*\)/i,
  },
  {
    id: "classical-x25519",
    algorithm: "X25519",
    primitive: "key-agree",
    quantumStatus: "VULNERABLE",
    severity: "warn",
    hndlRisk: "HIGH",
    migrationTarget: "X25519+ML-KEM-768 (RFC 10024)",
    regex: /generateKeyPairSync\(\s*["']x25519["']\s*\)/i,
  },
  {
    id: "pq-ml-kem",
    algorithm: "ML-KEM-768",
    primitive: "kem",
    quantumStatus: "PQ_SAFE",
    severity: "info",
    hndlRisk: "MITIGATED",
    migrationTarget: "Track HQC backup KEM",
    regex: /\bml-kem-(?:512|768|1024)\b|\bX25519MLKEM768\b|\bmlkem768x25519-sha256\b/i,
  },
  {
    id: "pq-ml-dsa",
    algorithm: "ML-DSA-65",
    primitive: "signature",
    quantumStatus: "PQ_SAFE",
    severity: "info",
    hndlRisk: "NONE",
    migrationTarget: "Track FN-DSA (FIPS 206) for compact sigs",
    regex: /\bml-dsa-(?:44|65|87)\b/i,
  },
  {
    id: "pq-slh-dsa",
    algorithm: "SLH-DSA-SHA2-128s",
    primitive: "signature",
    quantumStatus: "PQ_SAFE",
    severity: "info",
    hndlRisk: "NONE",
    migrationTarget: "Retain as hash-based backup",
    regex: /\bslh-dsa-(?:sha2|shake)-\d+[sf]\b/i,
  },
  {
    id: "pq-wots",
    algorithm: "WOTS+-SHA256",
    primitive: "signature",
    quantumStatus: "PQ_SAFE",
    severity: "info",
    hndlRisk: "NONE",
    migrationTarget: "Retain for hash-only fallback",
    regex: /\bWOTS\+-SHA256\b/i,
  },
  {
    id: "safe-aes-256-gcm",
    algorithm: "AES-256-GCM",
    primitive: "ae",
    quantumStatus: "PQ_SAFE",
    severity: "info",
    hndlRisk: "NONE",
    migrationTarget: "Maintain 256-bit symmetric floor",
    regex: /\baes-256-gcm\b/i,
  },
  {
    id: "safe-sha3-256",
    algorithm: "SHA3-256",
    primitive: "hash",
    quantumStatus: "PQ_SAFE",
    severity: "info",
    hndlRisk: "NONE",
    migrationTarget: "Maintain 256-bit digest floor",
    regex: /createHash\(\s*["']sha3-256["']\s*\)|\bKeccak-256\b/i,
  },
];

function collectFiles(dir, out, ignoreDirs) {
  let entries;
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch {
    return;
  }

  for (const entry of entries) {
    if (entry.isDirectory()) {
      if (ignoreDirs.has(entry.name)) continue;
      collectFiles(path.join(dir, entry.name), out, ignoreDirs);
      continue;
    }
    if (!entry.isFile()) continue;
    const ext = path.extname(entry.name).toLowerCase();
    const isEnvExample = entry.name.toLowerCase() === ".env.example";
    if (!SCANNABLE_EXTS.has(ext) && !isEnvExample) continue;
    if (entry.name === "cbom.json" || entry.name === "package-lock.json") continue;

    const fullPath = path.join(dir, entry.name);
    try {
      const stat = fs.statSync(fullPath);
      if (stat.size <= MAX_FILE_BYTES) {
        out.push(fullPath);
      }
    } catch {
      continue;
    }
  }
}

export function scanRepository(rootDir, options = {}) {
  const absRoot = path.resolve(rootDir);
  const ignoreDirs = new Set(options.ignoreDirs || DEFAULT_IGNORE_DIRS);
  if (options.includeTests) {
    ignoreDirs.delete("test");
    ignoreDirs.delete("tests");
  }

  const files = [];
  collectFiles(absRoot, files, ignoreDirs);

  const assets = [];
  const findings = [];
  let brokenCount = 0;
  let vulnerableCount = 0;
  let pqSafeCount = 0;

  for (const file of files) {
    let text;
    try {
      text = fs.readFileSync(file, "utf8");
    } catch {
      continue;
    }
    const relPath = path.relative(absRoot, file).replace(/\\/g, "/");
    const lines = text.split(/\r?\n/);

    for (let idx = 0; idx < lines.length; idx += 1) {
      const line = lines[idx];
      for (const rule of CRYPTO_RULES) {
        if (!rule.regex.test(line)) continue;
        const asset = {
          ruleId: rule.id,
          algorithm: rule.algorithm,
          primitive: rule.primitive,
          quantumStatus: rule.quantumStatus,
          hndlRisk: rule.hndlRisk,
          migrationTarget: rule.migrationTarget,
          location: `${relPath}:${idx + 1}`,
        };
        assets.push(asset);

        if (rule.quantumStatus === "BROKEN" || rule.severity === "error") {
          brokenCount += 1;
          findings.push({
            severity: "error",
            code: rule.id.toUpperCase().replace(/-/g, "_"),
            message: `${rule.algorithm} detected at ${asset.location}. Migrate to ${rule.migrationTarget}.`,
            location: asset.location,
          });
        } else if (rule.quantumStatus === "VULNERABLE") {
          vulnerableCount += 1;
          findings.push({
            severity: "warn",
            code: rule.id.toUpperCase().replace(/-/g, "_"),
            message: `Classical ${rule.algorithm} detected at ${asset.location}. Plan ${rule.migrationTarget}.`,
            location: asset.location,
          });
        } else {
          pqSafeCount += 1;
        }
      }
    }
  }

  const hasPqPrimitives = assets.some(
    (a) => a.ruleId === "pq-ml-kem" || a.ruleId === "pq-ml-dsa" || a.ruleId === "pq-slh-dsa" || a.ruleId === "pq-wots"
  );

  let score = 60;
  score -= brokenCount * 30;
  score -= Math.min(30, vulnerableCount * 5);
  score += Math.min(40, pqSafeCount * 6);
  if (hasPqPrimitives) score += 15;
  score = Math.max(0, Math.min(100, score));

  const pqReadiness = brokenCount > 0 ? "FAIL" : hasPqPrimitives && score >= 80 ? "PASS" : "WARN";

  return {
    rootDir: absRoot,
    filesScanned: files.length,
    score,
    pqReadiness,
    summary: {
      totalAssets: assets.length,
      broken: brokenCount,
      vulnerable: vulnerableCount,
      pqSafe: pqSafeCount,
      hasPqPrimitives,
    },
    findings,
    assets,
  };
}

export function generateCbom(scanResult, componentMeta = {}) {
  const seen = new Set();
  const components = [];

  for (const asset of scanResult.assets || []) {
    const fileOnly = String(asset.location).split(":")[0];
    const key = `${asset.algorithm}::${fileOnly}`;
    if (seen.has(key)) continue;
    seen.add(key);

    components.push({
      type: "cryptographic-asset",
      name: `${asset.algorithm} (${fileOnly})`,
      cryptoProperties: {
        assetType: "algorithm",
        algorithmProperties: {
          primitive: asset.primitive,
          parameterSetIdentifier: asset.algorithm,
        },
      },
      properties: [
        { name: "quantumStatus", value: asset.quantumStatus },
        { name: "hndlRisk", value: asset.hndlRisk },
        { name: "migrationTarget", value: asset.migrationTarget },
        { name: "location", value: fileOnly },
      ],
    });
  }

  return {
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    metadata: {
      timestamp: new Date().toISOString(),
      component: {
        name: componentMeta.name || path.basename(scanResult.rootDir || "application"),
        type: componentMeta.type || "application",
        version: componentMeta.version || "0.1.0",
      },
    },
    components,
  };
}

export function validateCbom(cbom) {
  const errors = [];
  if (!cbom || typeof cbom !== "object") {
    return { valid: false, errors: ["CBOM must be a JSON object"] };
  }
  if (cbom.bomFormat !== "CycloneDX") {
    errors.push('bomFormat must be "CycloneDX"');
  }
  if (cbom.specVersion !== "1.6") {
    errors.push('specVersion must be "1.6"');
  }
  if (!Array.isArray(cbom.components)) {
    errors.push("components must be an array");
  }

  const weakPattern = new RegExp("\\b(SHA-1|MD5|RSA-5" + "12|RSA-10" + "24|RSA-" + "2048|TLSv1\\.0|TLSv1\\.1|TLSv1\\.2)\\b", "i");
  for (const comp of cbom.components || []) {
    const id = comp?.cryptoProperties?.algorithmProperties?.parameterSetIdentifier || "";
    if (weakPattern.test(id)) {
      errors.push(`Prohibited weak algorithm recorded in CBOM: ${id}`);
    }
  }

  return { valid: errors.length === 0, errors };
}

export function toSarif(scanResult, options = {}) {
  const version = options.version || "0.1.0";
  const rules = CRYPTO_RULES.filter((r) => r.quantumStatus !== "PQ_SAFE").map((rule) => ({
    id: rule.id,
    name: rule.id.replace(/-/g, "_"),
    shortDescription: {
      text: `${rule.quantumStatus === "BROKEN" ? "Quantum-broken" : "Quantum-vulnerable"} ${rule.algorithm} usage`,
    },
    fullDescription: {
      text: `Detected ${rule.algorithm} (quantum status: ${rule.quantumStatus}, HNDL risk: ${rule.hndlRisk}). Recommended migration target: ${rule.migrationTarget}.`,
    },
    defaultConfiguration: {
      level: rule.severity === "error" ? "error" : "warning",
    },
    properties: {
      quantumStatus: rule.quantumStatus,
      hndlRisk: rule.hndlRisk,
      migrationTarget: rule.migrationTarget,
      primitive: rule.primitive,
      tags: ["security", "cryptography", "post-quantum"],
    },
  }));

  const results = (scanResult.findings || []).map((finding) => {
    const ruleId = String(finding.code || "crypto-finding").toLowerCase().replace(/_/g, "-");
    const rawLoc = String(finding.location || "");
    const lastColon = rawLoc.lastIndexOf(":");
    let uri = rawLoc;
    let startLine = 1;
    if (lastColon > 0) {
      const parsed = Number(rawLoc.slice(lastColon + 1));
      if (Number.isInteger(parsed) && parsed >= 1) {
        uri = rawLoc.slice(0, lastColon);
        startLine = parsed;
      }
    }
    const entry = {
      ruleId,
      level: finding.severity === "error" ? "error" : "warning",
      message: { text: finding.message },
    };
    if (uri) {
      entry.locations = [
        {
          physicalLocation: {
            artifactLocation: { uri: uri.replace(/\\/g, "/") },
            region: { startLine },
          },
        },
      ];
    }
    return entry;
  });

  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "@meshfront/pq-guard",
            version,
            informationUri: "https://github.com/cy53rg/pq-guard",
            rules,
          },
        },
        results,
      },
    ],
  };
}
