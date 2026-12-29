// Zero-dependency Post-Quantum Cryptography primitives for @meshfront/pq-guard.
// Supports native Node.js >= 24.7 (OpenSSL 3.5+) FIPS 203 (ML-KEM-768/1024),
// FIPS 204 (ML-DSA-65/87), and FIPS 205 (SLH-DSA-SHA2-128s), plus pure-hash
// WOTS+-SHA256 for Node 20 and 22 compatibility.

import crypto from "node:crypto";

const WOTS_W = 16;
const WOTS_N = 32;
const WOTS_L1 = 64;
const WOTS_L = WOTS_L1 + 3;

function canGenerateKeyPair(alg) {
  try {
    crypto.generateKeyPairSync(alg);
    return true;
  } catch {
    return false;
  }
}

export function detectPqCapabilities() {
  const hasKemApi =
    typeof crypto.encapsulate === "function" && typeof crypto.decapsulate === "function";
  return {
    nodeVersion: process.version,
    opensslVersion: process.versions.openssl || "unknown",
    nativeMlKem768: hasKemApi && canGenerateKeyPair("ml-kem-768"),
    nativeMlKem1024: hasKemApi && canGenerateKeyPair("ml-kem-1024"),
    nativeMlDsa65: canGenerateKeyPair("ml-dsa-65"),
    nativeMlDsa87: canGenerateKeyPair("ml-dsa-87"),
    nativeSlhDsa: canGenerateKeyPair("slh-dsa-sha2-128s"),
    wotsSha256: true,
  };
}

function wotsChain(value, startStep, steps, chainIndex, pubSeed) {
  let acc = Buffer.from(value);
  const idxBuf = Buffer.alloc(4);
  idxBuf.writeUInt32BE(chainIndex, 0);
  const stepBuf = Buffer.alloc(1);
  const prefix = Buffer.from("wots+");

  for (let s = startStep; s < startStep + steps; s += 1) {
    stepBuf.writeUInt8(s, 0);
    acc = crypto
      .createHash("sha256")
      .update(prefix)
      .update(pubSeed)
      .update(idxBuf)
      .update(stepBuf)
      .update(acc)
      .digest();
  }
  return acc;
}

function messageToWotsNibbles(message) {
  const msgBuf = Buffer.isBuffer(message) ? message : Buffer.from(message);
  const digest = crypto.createHash("sha256").update(msgBuf).digest();
  const digits = [];
  let checksum = 0;

  for (let i = 0; i < digest.length; i += 1) {
    const byte = digest[i];
    const hi = (byte >> 4) & 0x0f;
    const lo = byte & 0x0f;
    digits.push(hi, lo);
    checksum += WOTS_W - 1 - hi + (WOTS_W - 1 - lo);
  }

  digits.push((checksum >> 8) & 0x0f, (checksum >> 4) & 0x0f, checksum & 0x0f);
  return digits;
}

function deriveWotsSecretElement(seed, pubSeed, chainIndex) {
  const idxBuf = Buffer.alloc(4);
  idxBuf.writeUInt32BE(chainIndex, 0);
  return crypto.createHash("sha256").update(seed).update(pubSeed).update(idxBuf).digest();
}

function compressWotsPublicKey(pkElements, pubSeed) {
  const hasher = crypto.createHash("sha256").update(Buffer.from("wots+-pk")).update(pubSeed);
  for (const el of pkElements) {
    hasher.update(el);
  }
  return hasher.digest("hex");
}

export function generateWotsKeyPair(seed) {
  const secretSeed = seed ? Buffer.from(seed) : crypto.randomBytes(WOTS_N);
  if (secretSeed.length !== WOTS_N) {
    throw new Error(`WOTS+ seed must be ${WOTS_N} bytes`);
  }
  const pubSeed = crypto.randomBytes(WOTS_N);
  const skElements = [];
  const pkElements = [];

  for (let i = 0; i < WOTS_L; i += 1) {
    const sk = deriveWotsSecretElement(secretSeed, pubSeed, i);
    skElements.push(sk);
    pkElements.push(wotsChain(sk, 0, WOTS_W - 1, i, pubSeed));
  }

  return {
    alg: "WOTS+-SHA256",
    pubSeed: pubSeed.toString("hex"),
    publicKey: compressWotsPublicKey(pkElements, pubSeed),
    skElements,
  };
}

export function signWots(message, keyPair) {
  const pubSeed = Buffer.from(keyPair.pubSeed, "hex");
  const digits = messageToWotsNibbles(message);
  const sigChunks = [];

  for (let i = 0; i < WOTS_L; i += 1) {
    sigChunks.push(wotsChain(keyPair.skElements[i], 0, digits[i], i, pubSeed));
  }

  return {
    alg: "WOTS+-SHA256",
    pubSeed: keyPair.pubSeed,
    publicKey: keyPair.publicKey,
    signature: Buffer.concat(sigChunks).toString("base64"),
  };
}

export function verifyWots(message, sigObj) {
  try {
    if (!sigObj || sigObj.alg !== "WOTS+-SHA256") return false;
    const pubSeed = Buffer.from(sigObj.pubSeed, "hex");
    const sigBytes = Buffer.from(sigObj.signature, "base64");
    if (pubSeed.length !== WOTS_N || sigBytes.length !== WOTS_L * WOTS_N) return false;
    if (typeof sigObj.publicKey !== "string" || !/^[0-9a-f]{64}$/i.test(sigObj.publicKey)) {
      return false;
    }

    const digits = messageToWotsNibbles(message);
    const reconstructed = [];
    for (let i = 0; i < WOTS_L; i += 1) {
      const start = digits[i];
      const chunk = sigBytes.subarray(i * WOTS_N, (i + 1) * WOTS_N);
      reconstructed.push(wotsChain(chunk, start, WOTS_W - 1 - start, i, pubSeed));
    }

    const candidateHex = compressWotsPublicKey(reconstructed, pubSeed);
    const a = Buffer.from(candidateHex, "hex");
    const b = Buffer.from(sigObj.publicKey, "hex");
    return a.length === b.length && crypto.timingSafeEqual(a, b);
  } catch {
    return false;
  }
}

export function canonicalJson(value) {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return "[" + value.map((item) => canonicalJson(item)).join(",") + "]";
  }
  const keys = Object.keys(value).sort();
  return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonicalJson(value[k])).join(",") + "}";
}

function sha3Commitment(bytes) {
  return "0x" + crypto.createHash("sha3-256").update(bytes).digest("hex");
}

export function generateHybridSigningKeys() {
  const caps = detectPqCapabilities();
  const ed25519 = crypto.generateKeyPairSync("ed25519");
  const mlDsa65 = caps.nativeMlDsa65 ? crypto.generateKeyPairSync("ml-dsa-65") : null;
  const slhDsa = caps.nativeSlhDsa ? crypto.generateKeyPairSync("slh-dsa-sha2-128s") : null;
  const wots = generateWotsKeyPair();
  return { ed25519, mlDsa65, slhDsa, wots };
}

export function signHybridWotsReceipt(payload, edPrivateKey, wotsKeyPair) {
  const canonicalPayload = canonicalJson(payload);
  const envelope = {
    cryptoVersion: "1",
    sigAlg: "Ed25519+WOTS+-SHA256",
    payload: canonicalPayload,
  };
  const message = Buffer.from(JSON.stringify(envelope));
  const edSig = crypto.sign(null, message, edPrivateKey);
  const wotsSig = signWots(message, wotsKeyPair);
  const wotsSigBytes = Buffer.from(wotsSig.signature, "base64");

  return {
    ...envelope,
    wotsPubSeed: wotsSig.pubSeed,
    wotsPublicKey: wotsSig.publicKey,
    signatures: {
      ed25519: edSig.toString("base64"),
      wotsSha256: wotsSig.signature,
    },
    pqCommitment: sha3Commitment(wotsSigBytes),
  };
}

export function verifyHybridWotsReceipt(signed, edPublicKey, expectedWotsPublicKey) {
  try {
    if (!signed || signed.cryptoVersion !== "1" || signed.sigAlg !== "Ed25519+WOTS+-SHA256") {
      return false;
    }
    if (!signed.signatures?.ed25519 || !signed.signatures?.wotsSha256) return false;
    if (expectedWotsPublicKey && signed.wotsPublicKey !== expectedWotsPublicKey) return false;

    const message = Buffer.from(
      JSON.stringify({
        cryptoVersion: signed.cryptoVersion,
        sigAlg: signed.sigAlg,
        payload: signed.payload,
      })
    );
    const edOk = crypto.verify(
      null,
      message,
      edPublicKey,
      Buffer.from(signed.signatures.ed25519, "base64")
    );
    const wotsSigBytes = Buffer.from(signed.signatures.wotsSha256, "base64");
    const wotsOk = verifyWots(message, {
      alg: "WOTS+-SHA256",
      pubSeed: signed.wotsPubSeed,
      publicKey: signed.wotsPublicKey,
      signature: signed.signatures.wotsSha256,
    });
    const commitOk = signed.pqCommitment === sha3Commitment(wotsSigBytes);
    return edOk && wotsOk && commitOk;
  } catch {
    return false;
  }
}

export function signHybridMlDsaReceipt(payload, edPrivateKey, mlDsaPrivateKey) {
  const canonicalPayload = canonicalJson(payload);
  const envelope = {
    cryptoVersion: "1",
    sigAlg: "Ed25519+ML-DSA-65",
    payload: canonicalPayload,
  };
  const message = Buffer.from(JSON.stringify(envelope));
  const edSig = crypto.sign(null, message, edPrivateKey);
  const mlDsaSig = crypto.sign(null, message, mlDsaPrivateKey);

  return {
    ...envelope,
    signatures: {
      ed25519: edSig.toString("base64"),
      mlDsa65: mlDsaSig.toString("base64"),
    },
    pqCommitment: sha3Commitment(mlDsaSig),
  };
}

export function verifyHybridMlDsaReceipt(signed, edPublicKey, mlDsaPublicKey) {
  try {
    if (!signed || signed.cryptoVersion !== "1" || signed.sigAlg !== "Ed25519+ML-DSA-65") {
      return false;
    }
    if (!signed.signatures?.ed25519 || !signed.signatures?.mlDsa65) return false;

    const message = Buffer.from(
      JSON.stringify({
        cryptoVersion: signed.cryptoVersion,
        sigAlg: signed.sigAlg,
        payload: signed.payload,
      })
    );
    const edOk = crypto.verify(
      null,
      message,
      edPublicKey,
      Buffer.from(signed.signatures.ed25519, "base64")
    );
    const pqSigBuf = Buffer.from(signed.signatures.mlDsa65, "base64");
    const pqOk = crypto.verify(null, message, mlDsaPublicKey, pqSigBuf);
    const commitOk = signed.pqCommitment === sha3Commitment(pqSigBuf);
    return edOk && pqOk && commitOk;
  } catch {
    return false;
  }
}

export function signHybridSlhDsaReceipt(payload, edPrivateKey, slhDsaPrivateKey) {
  const canonicalPayload = canonicalJson(payload);
  const envelope = {
    cryptoVersion: "1",
    sigAlg: "Ed25519+SLH-DSA-SHA2-128s",
    payload: canonicalPayload,
  };
  const message = Buffer.from(JSON.stringify(envelope));
  const edSig = crypto.sign(null, message, edPrivateKey);
  const slhSig = crypto.sign(null, message, slhDsaPrivateKey);

  return {
    ...envelope,
    signatures: {
      ed25519: edSig.toString("base64"),
      slhDsa: slhSig.toString("base64"),
    },
    pqCommitment: sha3Commitment(slhSig),
  };
}

export function verifyHybridSlhDsaReceipt(signed, edPublicKey, slhDsaPublicKey) {
  try {
    if (
      !signed ||
      signed.cryptoVersion !== "1" ||
      signed.sigAlg !== "Ed25519+SLH-DSA-SHA2-128s"
    ) {
      return false;
    }
    if (!signed.signatures?.ed25519 || !signed.signatures?.slhDsa) return false;

    const message = Buffer.from(
      JSON.stringify({
        cryptoVersion: signed.cryptoVersion,
        sigAlg: signed.sigAlg,
        payload: signed.payload,
      })
    );
    const edOk = crypto.verify(
      null,
      message,
      edPublicKey,
      Buffer.from(signed.signatures.ed25519, "base64")
    );
    const pqSigBuf = Buffer.from(signed.signatures.slhDsa, "base64");
    const pqOk = crypto.verify(null, message, slhDsaPublicKey, pqSigBuf);
    const commitOk = signed.pqCommitment === sha3Commitment(pqSigBuf);
    return edOk && pqOk && commitOk;
  } catch {
    return false;
  }
}

export function encryptHybridHndl(plaintext, recipientX25519Pub, recipientMlKemPub, kemAlg = "X25519+ML-KEM-768") {
  if (kemAlg !== "X25519+ML-KEM-768" && kemAlg !== "X25519+ML-KEM-1024") {
    throw new Error(`Unsupported hybrid KEM algorithm: ${kemAlg}`);
  }
  const plainBuf = Buffer.isBuffer(plaintext) ? plaintext : Buffer.from(plaintext);
  const ephX = crypto.generateKeyPairSync("x25519");
  const classicalSecret = crypto.diffieHellman({
    privateKey: ephX.privateKey,
    publicKey: recipientX25519Pub,
  });
  const { ciphertext: kemCt, sharedKey: pqSecret } = crypto.encapsulate(recipientMlKemPub);
  const header = {
    cryptoVersion: "1",
    kemAlg,
    aead: "AES-256-GCM",
    kdf: "HKDF-SHA-256",
  };
  const aad = Buffer.from(JSON.stringify(header));
  const salt = crypto.randomBytes(32);
  const ikm = Buffer.concat([classicalSecret, pqSecret]);
  const info = Buffer.concat([Buffer.from("meshfront-pq-guard-hndl-v1:"), aad]);
  const key = Buffer.from(crypto.hkdfSync("sha256", ikm, salt, info, 32));
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  cipher.setAAD(aad);
  const ciphertext = Buffer.concat([cipher.update(plainBuf), cipher.final()]);
  const tag = cipher.getAuthTag();

  return {
    header,
    ephemeralX25519Pub: ephX.publicKey.export({ type: "spki", format: "der" }).toString("base64"),
    mlKemCiphertext: kemCt.toString("base64"),
    salt: salt.toString("base64"),
    iv: iv.toString("base64"),
    tag: tag.toString("base64"),
    ciphertext: ciphertext.toString("base64"),
  };
}

export function decryptHybridHndl(envelope, recipientX25519Priv, recipientMlKemPriv) {
  const allowedKems = new Set(["X25519+ML-KEM-768", "X25519+ML-KEM-1024"]);
  if (
    !envelope?.header ||
    envelope.header.cryptoVersion !== "1" ||
    !allowedKems.has(envelope.header.kemAlg) ||
    envelope.header.aead !== "AES-256-GCM" ||
    envelope.header.kdf !== "HKDF-SHA-256"
  ) {
    throw new Error("Unsupported or downgraded crypto suite");
  }
  const aad = Buffer.from(JSON.stringify(envelope.header));
  const ephPub = crypto.createPublicKey({
    key: Buffer.from(envelope.ephemeralX25519Pub, "base64"),
    format: "der",
    type: "spki",
  });
  const classicalSecret = crypto.diffieHellman({
    privateKey: recipientX25519Priv,
    publicKey: ephPub,
  });
  const pqSecret = crypto.decapsulate(
    recipientMlKemPriv,
    Buffer.from(envelope.mlKemCiphertext, "base64")
  );
  const ikm = Buffer.concat([classicalSecret, pqSecret]);
  const info = Buffer.concat([Buffer.from("meshfront-pq-guard-hndl-v1:"), aad]);
  const key = Buffer.from(
    crypto.hkdfSync("sha256", ikm, Buffer.from(envelope.salt, "base64"), info, 32)
  );
  const decipher = crypto.createDecipheriv("aes-256-gcm", key, Buffer.from(envelope.iv, "base64"));
  decipher.setAAD(aad);
  decipher.setAuthTag(Buffer.from(envelope.tag, "base64"));
  return Buffer.concat([
    decipher.update(Buffer.from(envelope.ciphertext, "base64")),
    decipher.final(),
  ]);
}

export function checkPqPayloadBudget(envelope, maxBytes = 8192) {
  const bytes = Buffer.byteLength(
    typeof envelope === "string" ? envelope : JSON.stringify(envelope),
    "utf8"
  );
  return {
    bytes,
    fitsCookie: bytes <= 4096,
    fitsHttpHeader: bytes <= 8192,
    fitsCardanoTx: bytes <= 16384,
    withinBudget: bytes <= maxBytes,
  };
}
