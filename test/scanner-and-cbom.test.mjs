import { execFileSync, spawnSync } from "node:child_process";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { generateCbom, scanRepository, toSarif, validateCbom } from "../src/scanner.mjs";

function makeTempRepo(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "pq-guard-scan-"));
  for (const [rel, content] of Object.entries(files)) {
    const target = path.join(dir, rel);
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, content, "utf8");
  }
  return dir;
}

test("scanRepository flags broken weak primitives with FAIL verdict", () => {
  const dir = makeTempRepo({
    "src/legacy.js": [
      'import crypto from "node:crypto";',
      'export const h1 = crypto.createHash("sha1");',
      'export const h2 = crypto.createHash("md5");',
      'export const kp = { modulusLength: 2048 };',
    ].join("\n"),
  });
  try {
    const scan = scanRepository(dir);
    assert.equal(scan.pqReadiness, "FAIL");
    assert.ok(scan.summary.broken >= 3);
    const cbom = generateCbom(scan, { name: "legacy-app" });
    const check = validateCbom(cbom);
    assert.equal(check.valid, false);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("scanRepository returns WARN for classical-only repository", () => {
  const dir = makeTempRepo({
    "src/wallet.js": 'const k = crypto.generateKeyPairSync("ed25519");\n',
  });
  try {
    const scan = scanRepository(dir);
    assert.equal(scan.pqReadiness, "WARN");
    assert.equal(scan.summary.broken, 0);
    assert.ok(scan.summary.vulnerable >= 1);
    const cbom = generateCbom(scan, { name: "classical-app" });
    assert.equal(validateCbom(cbom).valid, true);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("scanRepository returns PASS for PQ-hardened repository with valid CBOM", () => {
  const dir = makeTempRepo({
    "src/pq.mjs": [
      'const kem = "ml-kem-768";',
      'const dsa = "ml-dsa-65";',
      'const aead = "aes-256-gcm";',
      'const hash = crypto.createHash("sha3-256");',
      'const fallback = "WOTS+-SHA256";',
    ].join("\n"),
  });
  try {
    const scan = scanRepository(dir);
    assert.equal(scan.pqReadiness, "PASS");
    assert.equal(scan.summary.hasPqPrimitives, true);
    const cbom = generateCbom(scan, { name: "pq-app" });
    assert.equal(cbom.bomFormat, "CycloneDX");
    assert.equal(cbom.specVersion, "1.6");
    assert.equal(validateCbom(cbom).valid, true);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("toSarif emits valid SARIF 2.1.0 for broken, classical, and PQ-safe repos", () => {
  const brokenDir = makeTempRepo({
    "src/legacy.js": [
      'import crypto from "node:crypto";',
      'export const h1 = crypto.createHash("sha1");',
      'export const k1 = crypto.generateKeyPairSync("ed25519");',
    ].join("\n"),
  });
  const pqDir = makeTempRepo({
    "src/pq.mjs": [
      'const kem = "ml-kem-768";',
      'const dsa = "ml-dsa-65";',
      'const aead = "aes-256-gcm";',
      'const hash = crypto.createHash("sha3-256");',
    ].join("\n"),
  });
  try {
    const brokenSarif = toSarif(scanRepository(brokenDir));
    assert.equal(brokenSarif.$schema, "https://json.schemastore.org/sarif-2.1.0.json");
    assert.equal(brokenSarif.version, "2.1.0");
    assert.equal(brokenSarif.runs.length, 1);
    assert.equal(brokenSarif.runs[0].tool.driver.name, "@meshfront/pq-guard");
    assert.ok(brokenSarif.runs[0].tool.driver.rules.length >= 6);
    assert.ok(brokenSarif.runs[0].results.some((r) => r.level === "error" && r.ruleId === "weak-sha1"));
    assert.ok(brokenSarif.runs[0].results.some((r) => r.level === "warning" && r.ruleId === "classical-ed25519"));
    for (const res of brokenSarif.runs[0].results) {
      const phys = res.locations[0].physicalLocation;
      assert.equal(phys.artifactLocation.uri, "src/legacy.js");
      assert.ok(phys.region.startLine >= 1);
    }

    const pqSarif = toSarif(scanRepository(pqDir));
    assert.equal(pqSarif.version, "2.1.0");
    assert.equal(pqSarif.runs[0].results.length, 0);
  } finally {
    fs.rmSync(brokenDir, { recursive: true, force: true });
    fs.rmSync(pqDir, { recursive: true, force: true });
  }
});

test("CLI scan supports --format sarif, --out, and --fail-on warn", () => {
  const dir = makeTempRepo({
    "src/wallet.js": 'const k = crypto.generateKeyPairSync("ed25519");\n',
  });
  const outFile = path.join(dir, "reports", "pq-guard.sarif");
  const cli = path.resolve("bin/pq-guard.mjs");
  try {
    const warnRun = spawnSync(process.execPath, [cli, "scan", dir, "--format", "sarif", "--out", outFile, "--fail-on", "warn"], {
      encoding: "utf8",
    });
    assert.equal(warnRun.status, 1);
    assert.ok(fs.existsSync(outFile));
    const parsed = JSON.parse(fs.readFileSync(outFile, "utf8"));
    assert.equal(parsed.version, "2.1.0");
    assert.equal(parsed.runs[0].results.length, 1);

    const neverOut = execFileSync(
      process.execPath,
      [cli, "scan", dir, "--format", "sarif", "--fail-on", "never"],
      { encoding: "utf8" }
    );
    assert.equal(JSON.parse(neverOut).version, "2.1.0");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
