export interface PqCapabilities {
  nodeVersion: string;
  opensslVersion: string;
  nativeMlKem768: boolean;
  nativeMlKem1024: boolean;
  nativeMlDsa65: boolean;
  nativeMlDsa87: boolean;
  nativeSlhDsa: boolean;
  wotsSha256: true;
}

export interface PqPayloadBudgetResult {
  bytes: number;
  fitsCookie: boolean;
  fitsHttpHeader: boolean;
  fitsCardanoTx: boolean;
  withinBudget: boolean;
}

export interface PqFinding {
  severity: "warn" | "error";
  code: string;
  message: string;
  location?: string;
}

export interface PqScanResult {
  rootDir: string;
  filesScanned: number;
  score: number;
  pqReadiness: "PASS" | "WARN" | "FAIL";
  summary: {
    totalAssets: number;
    broken: number;
    vulnerable: number;
    pqSafe: number;
    hasPqPrimitives: boolean;
  };
  findings: PqFinding[];
  assets: Array<Record<string, unknown>>;
}

export declare function detectPqCapabilities(): PqCapabilities;
export declare function canonicalJson(value: unknown): string;
export declare function generateWotsKeyPair(seed?: Buffer): Record<string, unknown>;
export declare function signWots(message: Buffer | string, keyPair: Record<string, unknown>): Record<string, unknown>;
export declare function verifyWots(message: Buffer | string, sigObj: Record<string, unknown>): boolean;
export declare function generateHybridSigningKeys(): Record<string, unknown>;
export declare function signHybridWotsReceipt(payload: unknown, edPrivateKey: unknown, wotsKeyPair: Record<string, unknown>): Record<string, unknown>;
export declare function verifyHybridWotsReceipt(signed: Record<string, unknown>, edPublicKey: unknown, expectedWotsPublicKey?: string): boolean;
export declare function signHybridMlDsaReceipt(payload: unknown, edPrivateKey: unknown, mlDsaPrivateKey: unknown): Record<string, unknown>;
export declare function verifyHybridMlDsaReceipt(signed: Record<string, unknown>, edPublicKey: unknown, mlDsaPublicKey: unknown): boolean;
export declare function signHybridSlhDsaReceipt(payload: unknown, edPrivateKey: unknown, slhDsaPrivateKey: unknown): Record<string, unknown>;
export declare function verifyHybridSlhDsaReceipt(signed: Record<string, unknown>, edPublicKey: unknown, slhDsaPublicKey: unknown): boolean;
export declare function encryptHybridHndl(plaintext: Buffer | string, recipientX25519Pub: unknown, recipientMlKemPub: unknown, kemAlg?: string): Record<string, unknown>;
export declare function decryptHybridHndl(envelope: Record<string, unknown>, recipientX25519Priv: unknown, recipientMlKemPriv: unknown): Buffer;
export declare function checkPqPayloadBudget(envelope: unknown, maxBytes?: number): PqPayloadBudgetResult;
export declare function scanRepository(rootDir: string, options?: { ignoreDirs?: string[]; includeTests?: boolean }): PqScanResult;
export declare function generateCbom(scanResult: PqScanResult, componentMeta?: { name?: string; type?: string; version?: string }): Record<string, unknown>;
export declare function toSarif(scanResult: PqScanResult, options?: { version?: string }): Record<string, unknown>;
export declare function validateCbom(cbom: unknown): { valid: boolean; errors: string[] };
export declare function auditTlsEndpoint(host: string, options?: { port?: number; timeoutMs?: number }): Promise<Record<string, unknown>>;
export declare function classifyTlsResult(input: Record<string, unknown>): Record<string, unknown>;
export declare function auditLocalSsh(): Record<string, unknown>;
export declare function parseSshAuditOutput(versionText: string, kexListText: string): Record<string, unknown>;
export declare function inferChainFamily(chain?: string): "evm" | "solana" | "starknet" | "stellar" | "cardano";
export declare function evaluateWeb3PqReadiness(input?: Record<string, unknown>): Record<string, unknown>;
export declare function handleJsonRpcMessage(req: Record<string, unknown>, deps?: Record<string, unknown>): Promise<Record<string, unknown> | null>;
export declare function startStdioMcpServer(deps?: Record<string, unknown>): void;
