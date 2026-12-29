// Local OpenSSH Post-Quantum key-exchange auditor for @meshfront/pq-guard.

import { spawnSync } from "node:child_process";

const HARDENING_SNIPPET =
  "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256";

export function parseSshAuditOutput(versionText, kexListText) {
  const versionLine = String(versionText || "").trim().split(/\r?\n/)[0] || "unknown";
  const kexAlgorithms = String(kexListText || "")
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);

  const supportsMlKem = kexAlgorithms.includes("mlkem768x25519-sha256");
  const supportsSntrup = kexAlgorithms.some((k) => k.startsWith("sntrup761x25519-sha512"));
  const findings = [];
  const recommendations = [];

  let pqReadiness = "WARN";
  if (supportsMlKem) {
    pqReadiness = "PASS";
  } else if (supportsSntrup) {
    pqReadiness = "WARN";
    findings.push({
      severity: "warn",
      code: "SSH_INTERIM_PQ_ONLY",
      message: "OpenSSH supports sntrup761x25519-sha512 but lacks NIST FIPS 203 mlkem768x25519-sha256.",
    });
    recommendations.push("Upgrade OpenSSH to 9.9+ for mlkem768x25519-sha256.");
  } else {
    pqReadiness = "WARN";
    findings.push({
      severity: "warn",
      code: "SSH_CLASSICAL_KEX_ONLY",
      message: `SSH client (${versionLine}) does not advertise post-quantum hybrid key exchange.`,
    });
    recommendations.push("Upgrade to OpenSSH 9.9+ and configure ~/.ssh/config:");
    recommendations.push(HARDENING_SNIPPET);
  }

  return {
    version: versionLine,
    kexCount: kexAlgorithms.length,
    supportsMlKem768X25519: supportsMlKem,
    supportsSntrup761X25519: supportsSntrup,
    pqReadiness,
    findings,
    recommendations,
    recommendedConfig: HARDENING_SNIPPET,
  };
}

export function auditLocalSsh() {
  const ver = spawnSync("ssh", ["-V"], { encoding: "utf8", timeout: 5000 });
  if (ver.error) {
    return {
      version: "not-installed",
      kexCount: 0,
      supportsMlKem768X25519: false,
      supportsSntrup761X25519: false,
      pqReadiness: "WARN",
      findings: [
        {
          severity: "warn",
          code: "SSH_NOT_AVAILABLE",
          message: `Could not run local ssh binary: ${ver.error.message}`,
        },
      ],
      recommendations: ["Install OpenSSH 9.9+ if connecting to production servers over SSH."],
      recommendedConfig: HARDENING_SNIPPET,
    };
  }
  const kex = spawnSync("ssh", ["-Q", "kex"], { encoding: "utf8", timeout: 5000 });
  const versionOutput = `${ver.stderr || ""}\n${ver.stdout || ""}`;
  return parseSshAuditOutput(versionOutput, kex.stdout || "");
}
