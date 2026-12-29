import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { generateCbom, scanRepository, validateCbom } from "../src/scanner.mjs";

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
