# @meshfront/pq-guard

Zero-dependency Post-Quantum Cryptography (PQC) CLI, SDK, CycloneDX 1.6 CBOM generator, SARIF 2.1.0 scanner, GitHub Action, live TLS 1.3 & OpenSSH auditor, multi-chain Web3 readiness scorer, and 6-tool MCP server by [MeshFrontLab](https://meshfrontlab.com).

- **Live Browser Workbench:** [https://cy53rg.github.io/pq-guard/](https://cy53rg.github.io/pq-guard/)
- **Repository:** [https://github.com/cy53rg/pq-guard](https://github.com/cy53rg/pq-guard)

## Features

- **Native NIST PQC + Pure-Hash Fallback (`src/crypto.mjs`):**
  - On Node.js `>= 24.7` (OpenSSL `3.5+`): zero-dependency FIPS 203 (`ML-KEM-768` / `ML-KEM-1024`), FIPS 204 (`ML-DSA-65`), and FIPS 205 (`SLH-DSA-SHA2-128s`).
  - On Node.js 20 and 22: pure-hash `WOTS+-SHA256` fallback (`Ed25519+WOTS+-SHA256`) with identical versioned agile envelopes.
  - Hybrid HNDL envelope encryption (`X25519+ML-KEM-768` + `HKDF-SHA-256` + `AES-256-GCM`) with AAD-bound headers rejecting ciphertext and suite-downgrade tampering.
- **Static Scanner & CycloneDX 1.6 CBOM (`src/scanner.mjs`):** Detects `SHA-1`, `MD5`, `RSA-2048`, `TLSv1.2`, `ecrecover`, `BN254`, `Ed25519`, `X25519`, `ML-KEM`, `ML-DSA`, `SLH-DSA`, `WOTS+-SHA256`, `AES-256-GCM`, and `SHA3-256`, emitting validated CycloneDX 1.6 JSON.
- **Live TLS 1.3 & SSH Auditors (`src/tls-audit.mjs`, `src/ssh-audit.mjs`):** Verifies whether endpoints negotiate post-quantum hybrid groups such as `X25519MLKEM768` (RFC 10024) and checks local OpenSSH for `mlkem768x25519-sha256`.
- **Multi-Chain Web3 Readiness (`src/web3-readiness.mjs`):** Tailored `PASS / WARN / FAIL` scoring for EVM, Solana, Starknet, Stellar, and Cardano.
- **Zero-Dependency MCP Server (`src/mcp-server.mjs`):** Exposes 6 JSON-RPC 2.0 stdio tools (`pq_scan_repo`, `pq_generate_cbom`, `pq_audit_tls`, `pq_audit_ssh`, `pq_web3_readiness`, `pq_check_payload_budget`).

## Quick Start

```bash
node bin/pq-guard.mjs capabilities
node bin/pq-guard.mjs scan .
node bin/pq-guard.mjs scan . --format sarif --out pq-guard.sarif --fail-on fail
node bin/pq-guard.mjs cbom . --out cbom.json
node bin/pq-guard.mjs tls cloudflare.com
node bin/pq-guard.mjs ssh
node bin/pq-guard.mjs web3 --chain ethereum-mainnet --outbound-tx 5
node bin/pq-guard.mjs mcp
```

## GitHub Action & Code Scanning (SARIF 2.1.0)

```yaml
name: Post-Quantum Audit

on: [push, pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  pq-guard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: cy53rg/pq-guard@v0.1.0
        with:
          directory: .
          fail-on: fail
          sarif-output: pq-guard.sarif
          cbom-output: cbom.json
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: pq-guard.sarif
```

## Testing

```bash
npm test
```

## Migration Timeline Alignment

- **EU PQC Coordinated Roadmap:** Cryptographic inventories and pilots by end of 2026; high-risk cutover by end of 2030; full transition by end of 2035.
- **U.S. CNSA 2.0:** Accelerated pure-PQ requirements for high-assurance systems.
- **Industry:** Cloudflare PQ completion target 2027; align with DORA, NIS2, GSMA, and applicable national/sector regulators.

## License

MIT
