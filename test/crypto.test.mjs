import assert from "node:assert/strict";
import crypto from "node:crypto";
import test from "node:test";
import {
  checkPqPayloadBudget,
  decryptHybridHndl,
  detectPqCapabilities,
  encryptHybridHndl,
  generateHybridSigningKeys,
  generateWotsKeyPair,
  signHybridMlDsaReceipt,
  signHybridSlhDsaReceipt,
  signHybridWotsReceipt,
  signWots,
  verifyHybridMlDsaReceipt,
  verifyHybridSlhDsaReceipt,
  verifyHybridWotsReceipt,
  verifyWots,
} from "../src/crypto.mjs";

test("detectPqCapabilities reports WOTS+ and boolean native flags", () => {
  const caps = detectPqCapabilities();
  assert.equal(caps.wotsSha256, true);
  assert.equal(typeof caps.nativeMlKem768, "boolean");
  assert.equal(typeof caps.nativeMlKem1024, "boolean");
  assert.equal(typeof caps.nativeMlDsa65, "boolean");
  assert.equal(typeof caps.nativeSlhDsa, "boolean");
});

test("WOTS+-SHA256 round-trips and rejects 1-bit tamper", () => {
  const kp = generateWotsKeyPair();
  const msg = Buffer.from("pq-guard-wots-test");
  const sig = signWots(msg, kp);
  assert.equal(verifyWots(msg, sig), true);
  assert.equal(verifyWots(Buffer.from("pq-guard-wots-tesT"), sig), false);

  const buf = Buffer.from(sig.signature, "base64");
  buf[0] ^= 0x01;
  assert.equal(verifyWots(msg, { ...sig, signature: buf.toString("base64") }), false);
});

test("Hybrid Ed25519+WOTS+-SHA256 receipt verifies, fits headers, rejects tamper/downgrade", () => {
  const keys = generateHybridSigningKeys();
  const signed = signHybridWotsReceipt({ service: "pq-guard", id: 1 }, keys.ed25519.privateKey, keys.wots);
  assert.equal(verifyHybridWotsReceipt(signed, keys.ed25519.publicKey, keys.wots.publicKey), true);

  const budget = checkPqPayloadBudget(signed, 8192);
  assert.equal(budget.withinBudget, true);
  assert.equal(budget.fitsHttpHeader, true);
  assert.equal(budget.fitsCardanoTx, true);

  const badEd = structuredClone(signed);
  const edBuf = Buffer.from(badEd.signatures.ed25519, "base64");
  edBuf[0] ^= 0x01;
  badEd.signatures.ed25519 = edBuf.toString("base64");
  assert.equal(verifyHybridWotsReceipt(badEd, keys.ed25519.publicKey), false);

  const badPq = structuredClone(signed);
  const pqBuf = Buffer.from(badPq.signatures.wotsSha256, "base64");
  pqBuf[0] ^= 0x01;
  badPq.signatures.wotsSha256 = pqBuf.toString("base64");
  assert.equal(verifyHybridWotsReceipt(badPq, keys.ed25519.publicKey), false);

  assert.equal(verifyHybridWotsReceipt({ ...signed, sigAlg: "Ed25519" }, keys.ed25519.publicKey), false);
});

test("Native ML-KEM-768/1024, ML-DSA-65, and SLH-DSA hybrid flows pass when supported", () => {
  const caps = detectPqCapabilities();
  if (!caps.nativeMlKem768 || !caps.nativeMlDsa65 || !caps.nativeSlhDsa) {
    return;
  }

  const rx = crypto.generateKeyPairSync("x25519");
  const rm768 = crypto.generateKeyPairSync("ml-kem-768");
  const pt = Buffer.from("meshfront-hndl-secret-archive");

  const enc768 = encryptHybridHndl(pt, rx.publicKey, rm768.publicKey, "X25519+ML-KEM-768");
  assert.deepEqual(decryptHybridHndl(enc768, rx.privateKey, rm768.privateKey), pt);

  const badCt = structuredClone(enc768);
  const ctBuf = Buffer.from(badCt.ciphertext, "base64");
  ctBuf[0] ^= 0x01;
  badCt.ciphertext = ctBuf.toString("base64");
  assert.throws(() => decryptHybridHndl(badCt, rx.privateKey, rm768.privateKey));

  const badTag = structuredClone(enc768);
  const tagBuf = Buffer.from(badTag.tag, "base64");
  tagBuf[0] ^= 0x01;
  badTag.tag = tagBuf.toString("base64");
  assert.throws(() => decryptHybridHndl(badTag, rx.privateKey, rm768.privateKey));

  const down = structuredClone(enc768);
  down.header.kemAlg = "X25519";
  assert.throws(() => decryptHybridHndl(down, rx.privateKey, rm768.privateKey));

  const rm1024 = crypto.generateKeyPairSync("ml-kem-1024");
  const enc1024 = encryptHybridHndl(pt, rx.publicKey, rm1024.publicKey, "X25519+ML-KEM-1024");
  assert.deepEqual(decryptHybridHndl(enc1024, rx.privateKey, rm1024.privateKey), pt);

  const keys = generateHybridSigningKeys();
  const mlSigned = signHybridMlDsaReceipt({ ok: true, id: 42 }, keys.ed25519.privateKey, keys.mlDsa65.privateKey);
  assert.equal(verifyHybridMlDsaReceipt(mlSigned, keys.ed25519.publicKey, keys.mlDsa65.publicKey), true);
  assert.equal(checkPqPayloadBudget(mlSigned, 8192).fitsCookie, false);
  assert.equal(checkPqPayloadBudget(mlSigned, 8192).fitsHttpHeader, true);

  const badMl = structuredClone(mlSigned);
  const mlBuf = Buffer.from(badMl.signatures.mlDsa65, "base64");
  mlBuf[0] ^= 0x01;
  badMl.signatures.mlDsa65 = mlBuf.toString("base64");
  assert.equal(verifyHybridMlDsaReceipt(badMl, keys.ed25519.publicKey, keys.mlDsa65.publicKey), false);
  assert.equal(verifyHybridMlDsaReceipt({ ...mlSigned, sigAlg: "Ed25519" }, keys.ed25519.publicKey, keys.mlDsa65.publicKey), false);

  const slhSigned = signHybridSlhDsaReceipt({ backup: true }, keys.ed25519.privateKey, keys.slhDsa.privateKey);
  assert.equal(verifyHybridSlhDsaReceipt(slhSigned, keys.ed25519.publicKey, keys.slhDsa.publicKey), true);
  assert.equal(checkPqPayloadBudget(slhSigned, 8192).fitsHttpHeader, false);
  assert.equal(checkPqPayloadBudget(slhSigned, 16384).fitsCardanoTx, true);
  assert.equal(verifyHybridSlhDsaReceipt({ ...slhSigned, sigAlg: "Ed25519" }, keys.ed25519.publicKey, keys.slhDsa.publicKey), false);
});
