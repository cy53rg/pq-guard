// Live TLS 1.3 Post-Quantum key-exchange auditor for @meshfront/pq-guard.

import tls from "node:tls";

const PQ_GROUP_RE = /MLKEM|KYBER|SNTRUP/i;

export function classifyTlsResult({ host, port, protocol, cipher, ephemeralKeyInfo, certValidTo }) {
  const cipherName = cipher?.standardName || cipher?.name || "unknown";
  const groupName = ephemeralKeyInfo?.name || "unknown";
  const findings = [];
  const recommendations = [];

  let pqReadiness = "WARN";
  let hndlRisk = "HIGH";

  if (protocol !== "TLSv1.3") {
    pqReadiness = "FAIL";
    hndlRisk = "HIGH";
    findings.push({
      severity: "error",
      code: "TLS_BELOW_1_3",
      message: `Negotiated ${protocol || "unknown"} instead of TLSv1.3.`,
    });
    recommendations.push("Upgrade server/CDN to TLS 1.3 with X25519MLKEM768 (RFC 10024).");
  } else if (PQ_GROUP_RE.test(groupName)) {
    pqReadiness = "PASS";
    hndlRisk = "MITIGATED";
  } else {
    pqReadiness = "WARN";
    hndlRisk = "HIGH";
    findings.push({
      severity: "warn",
      code: "TLS_CLASSICAL_KEX_ONLY",
      message: `TLS 1.3 negotiated classical group "${groupName}" without post-quantum hybrid KEX.`,
    });
    recommendations.push(
      "Enable X25519MLKEM768 (OpenSSL 3.5+, Cloudflare, Go 1.24+, Node.js 24.7+) to defend against HNDL attacks."
    );
  }

  return {
    host,
    port,
    protocol: protocol || "unknown",
    cipher: cipherName,
    keyExchangeGroup: groupName,
    certValidTo: certValidTo || null,
    pqHybridKex: PQ_GROUP_RE.test(groupName),
    hndlRisk,
    pqReadiness,
    findings,
    recommendations,
  };
}

export function auditTlsEndpoint(host, options = {}) {
  const port = Number(options.port || 443);
  const timeoutMs = Number(options.timeoutMs || 8000);
  const connectImpl = options.connectImpl || tls.connect;

  return new Promise((resolve, reject) => {
    let settled = false;
    const finish = (fn, value) => {
      if (settled) return;
      settled = true;
      fn(value);
    };

    const socket = connectImpl(
      {
        host,
        port,
        servername: host,
        timeout: timeoutMs,
      },
      () => {
        try {
          const protocol = typeof socket.getProtocol === "function" ? socket.getProtocol() : null;
          const cipher = typeof socket.getCipher === "function" ? socket.getCipher() : null;
          const ephemeralKeyInfo =
            typeof socket.getEphemeralKeyInfo === "function" ? socket.getEphemeralKeyInfo() : null;
          const cert =
            typeof socket.getPeerCertificate === "function" ? socket.getPeerCertificate() : null;
          if (typeof socket.end === "function") socket.end();
          finish(
            resolve,
            classifyTlsResult({
              host,
              port,
              protocol,
              cipher,
              ephemeralKeyInfo,
              certValidTo: cert?.valid_to || null,
            })
          );
        } catch (err) {
          if (typeof socket.destroy === "function") socket.destroy();
          finish(reject, err);
        }
      }
    );

    if (typeof socket.on === "function") {
      socket.on("timeout", () => {
        if (typeof socket.destroy === "function") socket.destroy();
        finish(reject, new Error(`TLS audit timed out after ${timeoutMs}ms for ${host}:${port}`));
      });
      socket.on("error", (err) => {
        finish(reject, err);
      });
    }
  });
}
