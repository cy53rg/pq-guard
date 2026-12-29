# pq-guard v0.1.0 Launch Kit

Zero-fluff launch copy for `@meshfront/pq-guard` (`https://github.com/cy53rg/pq-guard`) and its live browser workbench (`https://cy53rg.github.io/pq-guard/`).

---

## 1. Show HN

**Title:**
`Show HN: pq-guard - Zero-dependency PQC scanner, CBOM 1.6 emitter, and TLS/SSH auditor`

**URL:**
`https://github.com/cy53rg/pq-guard`

**First Comment:**
```text
I built pq-guard because most post-quantum migration advice stays abstract until you can actually scan a repo, inspect your live TLS/SSH handshake, and emit a CI artifact.

What it ships with zero runtime npm dependencies (pure Node.js >=20):
- Native NIST PQC on Node 24.7+ (OpenSSL 3.5+): FIPS 203 (ML-KEM-768/1024), FIPS 204 (ML-DSA-65), and FIPS 205 (SLH-DSA-SHA2-128s), with a pure-hash WOTS+-SHA256 fallback on Node 20/22.
- Hybrid HNDL envelope encryption (X25519+ML-KEM-768 + HKDF-SHA-256 + AES-256-GCM) with AAD-bound headers so suite-downgrade tampering fails closed.
- Static scanner + SARIF 2.1.0 output (`--format sarif`) for GitHub Code Scanning + CycloneDX 1.6 CBOM generator (`cbom.json`).
- Live TLS 1.3 auditor checking for hybrid post-quantum key exchange (`X25519MLKEM768` / RFC 10024) and local OpenSSH auditor checking for `mlkem768x25519-sha256`.
- Multi-chain Web3 readiness scorer (EVM, Solana, Starknet, Stellar, Cardano) and a 6-tool stdio MCP server.
- Composite GitHub Action (`uses: cy53rg/pq-guard@v0.1.0`).

Live workbench (no install): https://cy53rg.github.io/pq-guard/
Repo and v0.1.0 release: https://github.com/cy53rg/pq-guard

Feedback on scanner rules, false positives, or TLS/SSH edge cases is welcome.
```

---

## 2. X / Twitter Thread (`@o_optiq`)

**Post 1:**
```text
Shipping pq-guard v0.1.0: a zero-dependency Post-Quantum Cryptography (PQC) CLI, SDK, GitHub Action, and 6-tool MCP server.

Built on Node.js 24.7+ native OpenSSL 3.5 PQC (ML-KEM-768, ML-DSA-65, SLH-DSA) with a pure-hash WOTS+-SHA256 fallback for Node 20/22.

Live workbench: https://cy53rg.github.io/pq-guard/
Repo: https://github.com/cy53rg/pq-guard
```

**Post 2:**
```text
One command gives your team actionable PQC inventory instead of slideware:

- `pq-guard scan . --format sarif --out pq-guard.sarif` (GitHub Code Scanning)
- `pq-guard cbom . --out cbom.json` (CycloneDX 1.6 CBOM)
- `pq-guard tls cloudflare.com` (checks TLS 1.3 X25519MLKEM768)
- `pq-guard ssh` (checks OpenSSH mlkem768x25519-sha256)
```

**Post 3:**
```text
Add it to any GitHub repo in 5 lines:

```yaml
- uses: cy53rg/pq-guard@v0.1.0
  with:
    directory: .
    sarif-output: pq-guard.sarif
    cbom-output: cbom.json
```

MIT licensed, 19.2 kB tarball (81.2 kB unpacked), zero runtime deps. Tests pass across Node 22, Node 24, and an action-smoke job.
```

---

## 3. Reddit (`r/node` and `r/netsec`)

**Title (`r/node`):**
`Built pq-guard v0.1.0: zero-dependency Post-Quantum CLI using Node 24+ native ML-KEM/ML-DSA, SARIF 2.1.0, and CycloneDX 1.6 CBOM`

**Title (`r/netsec`):**
`pq-guard v0.1.0 (MIT): zero-dependency repo PQC scanner, SARIF 2.1.0 GitHub Action, CycloneDX 1.6 CBOM, and TLS 1.3 X25519MLKEM768 / OpenSSH auditor`

**Body:**
```text
With OpenSSL 3.5+ landing in Node.js 24.7+, we can run NIST FIPS 203 (ML-KEM-768/1024), FIPS 204 (ML-DSA-65), and FIPS 205 (SLH-DSA) directly from `node:crypto` with zero external packages.

I packaged that into pq-guard v0.1.0 (MIT, zero runtime deps, 19.2 kB tarball):
- Static crypto scanner emitting JSON or SARIF 2.1.0 for GitHub Code Scanning (`--format sarif --out pq-guard.sarif --fail-on fail|warn|never`)
- CycloneDX 1.6 CBOM generator (`pq-guard cbom . --out cbom.json`)
- Live TLS 1.3 handshake checker verifying `X25519MLKEM768` negotiation (RFC 10024)
- Local OpenSSH client checker for `mlkem768x25519-sha256`
- Hybrid HNDL envelope encryption (`X25519+ML-KEM-768` + `HKDF-SHA-256` + `AES-256-GCM`) with AAD-bound headers rejecting tamper and downgrade attempts
- Composite GitHub Action (`cy53rg/pq-guard@v0.1.0`) and 6-tool stdio MCP server
- Multi-chain Web3 readiness scoring for EVM, Solana, Starknet, Stellar, and Cardano

Repo: https://github.com/cy53rg/pq-guard
Browser workbench: https://cy53rg.github.io/pq-guard/

Note for CI: runs on Node 20/22 via pure-hash WOTS+-SHA256 fallback and upgrades automatically to native FIPS 203/204/205 on Node 24.7+. Happy to take feedback on scanner rule precision.
```

---

## 4. Publishing to npm (1-Command Operator Step)

Current `package.json` name is `@meshfront/pq-guard` (requires owning the `meshfront` npm org scope, or changing `"name"` to an available unscoped name before publishing).

```bash
npm login
npm pack --dry-run
npm publish --access public
```

Before running `npm publish`, confirm you are on the tagged `v0.1.0` commit with a clean working tree and green CI.
