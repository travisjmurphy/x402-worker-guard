// Strict TypeScript declarations for x402-worker-guard.

export type AddressKind = "evm" | "solana";

export interface PayToValidationSuccess {
  ok: true;
  payTo: string;
  kind: AddressKind;
}

export interface PayToValidationFailure {
  ok: false;
  code:
    | "missing"
    | "invalid_type"
    | "empty"
    | "whitespace"
    | "placeholder"
    | "malformed"
    | "zero_address"
    | "burn_address"
    | "network_mismatch";
  reason: string;
}

export type PayToValidationResult = PayToValidationSuccess | PayToValidationFailure;

export interface ValidatePayToOptions {
  network?: string;
  allowBurn?: boolean;
}

export interface WorkerEnv {
  X402_PAY_TO?: string;
  X402_FACILITATOR_URL?: string;
  X402_RECEIPT_PRIVATE_KEY?: string;
  CDP_API_KEY_ID?: string;
  CDP_API_KEY_SECRET?: string;
  [key: string]: unknown;
}

export interface CorsOptions {
  allowOrigin?: string;
  allowMethods?: string;
  allowHeaders?: string;
  exposeHeaders?: string;
  maxAgeSeconds?: number;
}

export interface SigningKeyDescriptor {
  kid: string;
  alg: "Ed25519";
  publicKey: string;
  jwk: {
    kty: "OKP";
    crv: "Ed25519";
    x: string;
  };
}

export interface GeneratedReceiptKeyPair {
  kid: string;
  alg: "Ed25519";
  publicKey: string;
  spki: string;
  publicJwk: {
    kty: "OKP";
    crv: "Ed25519";
    x: string;
  };
  privateKeyPem: string;
  privateKeySeed: string;
  keyPair: CryptoKeyPair;
}

export type Ed25519PrivateKeyInput =
  | CryptoKey
  | string
  | JsonWebKey
  | GeneratedReceiptKeyPair;

export type Ed25519PublicKeyInput =
  | CryptoKey
  | string
  | JsonWebKey
  | SigningKeyDescriptor
  | GeneratedReceiptKeyPair;

export interface ReceiptPayloadInput {
  route: string;
  requestHash: string;
  responseHash: string;
  timestamp: string;
  amount: string;
  network: string;
  payTo: string;
  txOrNonce: string;
  method?: string;
  payer?: string;
}

export interface SignedReceiptObject extends ReceiptPayloadInput {
  version: string;
  kid?: string;
}

export interface SignReceiptResult {
  receipt: SignedReceiptObject;
  signature: string;
  receiptHeader: string;
  signatureHeader: string;
  headers: Record<string, string>;
}

export interface VerifySignedReceiptOptions {
  expectedResponseBody?: string | Uint8Array;
  expectedRequestBody?: string | Uint8Array;
  expectedRoute?: string;
  expectedPayTo?: string;
  expectedNetwork?: string;
  expectedAmount?: string;
}

export interface VerifySignedReceiptResult {
  ok: boolean;
  valid: boolean;
  receipt: SignedReceiptObject | null;
  checks: Array<{ id: string; ok: boolean }>;
  error?: string;
}

export type CdpKeySecretInput = CryptoKey | string | JsonWebKey;
export type CdpPublicKeyInput = CryptoKey | string | JsonWebKey;

export interface CreateCdpJwtOptions {
  keyId: string;
  keySecret: CdpKeySecretInput;
  method?: string;
  host?: string;
  path?: string;
  url?: string;
  expiresInSeconds?: number;
  now?: number;
  nonce?: string;
}

export interface CdpJwtHeader {
  alg: "EdDSA" | "ES256";
  kid: string;
  typ: "JWT";
  nonce: string;
}

export interface CdpJwtPayload {
  sub: string;
  iss: "cdp";
  nbf: number;
  exp: number;
  uri?: string;
}

export interface CreateCdpJwtResult {
  token: string;
  header: CdpJwtHeader;
  payload: CdpJwtPayload;
  alg: "EdDSA" | "ES256";
}

export interface CreateCdpAuthHeadersOptions {
  keyId?: string;
  keySecret?: CdpKeySecretInput;
  env?: WorkerEnv;
  method?: string;
  host?: string;
  path?: string;
  url?: string;
  expiresInSeconds?: number;
  now?: number;
  nonce?: string;
}

export interface VerifyCdpJwtOptions {
  expectedUri?: string;
  expectedKeyId?: string;
  now?: number;
}

export interface VerifyCdpJwtResult {
  ok: boolean;
  header?: CdpJwtHeader;
  payload?: CdpJwtPayload;
  error?: string;
}

export type ValidationHookResult =
  | Response
  | { ok: true }
  | { ok: false; status?: number; error?: string; details?: unknown }
  | null
  | undefined
  | void;

export type WorkerHandler = (
  request: Request,
  env: WorkerEnv,
  ctx?: unknown
) => Response | Promise<Response>;

export type RequestValidator = (
  request: Request,
  env: WorkerEnv,
  ctx?: unknown
) => ValidationHookResult | Promise<ValidationHookResult>;

export interface X402RouteConfig {
  path: string | RegExp;
  method?: string;
  description?: string;
  amount?: string;
  network?: string;
  asset?: string;
  scheme?: string;
  maxTimeoutSeconds?: number;
  extra?: Record<string, unknown>;
  payTo?: string;
  allowNonJson?: boolean;
  inputSchema?: Record<string, unknown>;
  outputSchema?: Record<string, unknown>;
  toolName?: string;
  validateRequest?: RequestValidator;
  handler: WorkerHandler;
}

export interface X402GuardConfig {
  name?: string;
  version?: string;
  description?: string;
  path?: string;
  method?: string;
  payTo?: string;
  allowBurn?: boolean;
  network?: string;
  asset?: string;
  amount?: string;
  scheme?: string;
  maxTimeoutSeconds?: number;
  extra?: Record<string, unknown>;
  allowNonJson?: boolean;
  facilitatorUrl?: string;
  facilitatorFetch?: typeof fetch;
  cdpAuth?: boolean | { keyId?: string; keySecret?: CdpKeySecretInput };
  receiptSigningKey?: Ed25519PrivateKeyInput;
  receiptPublicKey?: Ed25519PublicKeyInput;
  receiptKeyId?: string;
  cors?: CorsOptions;
  discovery?: boolean;
  inputSchema?: Record<string, unknown>;
  outputSchema?: Record<string, unknown>;
  toolName?: string;
  validateRequest?: RequestValidator;
  handler?: WorkerHandler;
  fallbackHandler?: WorkerHandler;
  routes?: X402RouteConfig[];
}

export interface PaymentRequirement {
  scheme: string;
  network: string;
  amount: string;
  asset: string | null;
  payTo: string;
  maxTimeoutSeconds: number;
  extra?: Record<string, unknown>;
}

export interface PaymentRequiredPayload {
  x402Version: 2;
  error: string;
  resource: {
    url: string;
    description: string;
    mimeType: string;
  };
  accepts: PaymentRequirement[];
}

export interface X402GuardWorker {
  fetch(request: Request, env?: WorkerEnv, ctx?: unknown): Promise<Response>;
  buildPaymentRequired(requestUrl: string, env?: WorkerEnv): PaymentRequiredPayload;
}

export const RECEIPT_HEADER: "X-X402-Receipt";
export const RECEIPT_SIG_HEADER: "X-X402-Receipt-Sig";
export const RECEIPT_VERSION: string;
export const DEFAULT_EXPOSE_HEADERS: string;
export const DEFAULT_ALLOW_HEADERS: string;
export const DEFAULT_ALLOW_METHODS: string;
export const CANONICAL_USDC: Readonly<Record<string, string>>;
export const V1_NETWORK_TO_CAIP2: Readonly<Record<string, string>>;

export function createX402Guard(config?: X402GuardConfig): X402GuardWorker;

export function validatePayTo(value: unknown, options?: ValidatePayToOptions): PayToValidationResult;
export function resolvePayTo(env: WorkerEnv | undefined, config?: { payTo?: string; network?: string; allowBurn?: boolean }): PayToValidationResult;
export function paymentConfigUnavailableResponse(reason?: string): Response;
export function isEvmAddress(value: unknown): value is string;
export function isSolanaAddress(value: unknown): value is string;
export function isZeroAddress(value: unknown): boolean;
export function isBurnAddress(value: unknown): boolean;
export function networkFamily(network: unknown): AddressKind | null;

export function importCdpSigningKey(keySecret: CdpKeySecretInput): Promise<{ alg: "EdDSA" | "ES256"; key: CryptoKey }>;
export function createCdpJwt(options: CreateCdpJwtOptions): Promise<CreateCdpJwtResult>;
export function createCdpAuthHeaders(options: CreateCdpAuthHeadersOptions): Promise<{ Authorization: string }>;
export function verifyCdpJwt(token: string, publicKey: CdpPublicKeyInput, options?: VerifyCdpJwtOptions): Promise<VerifyCdpJwtResult>;

export function generateReceiptKeyPair(): Promise<GeneratedReceiptKeyPair>;
export function importReceiptSigningKey(privateKey: Ed25519PrivateKeyInput, options?: { extractable?: boolean }): Promise<CryptoKey>;
export function importReceiptVerifyKey(publicKey: Ed25519PublicKeyInput): Promise<CryptoKey>;
export function exportPublicKeyDescriptor(keyInput: Ed25519PublicKeyInput | Ed25519PrivateKeyInput, options?: { kid?: string }): Promise<SigningKeyDescriptor | null>;
export function signReceipt(payload: ReceiptPayloadInput, privateKey: Ed25519PrivateKeyInput, options?: { kid?: string }): Promise<SignReceiptResult>;
export function verifySignedReceipt(receiptHeader: string, signatureHeader: string, publicKey: Ed25519PublicKeyInput, options?: VerifySignedReceiptOptions): Promise<VerifySignedReceiptResult>;

export function normalizeNetwork(network?: string): string;
export function getDefaultAsset(network?: string): string | null;
export function getDefaultExtra(network?: string): Record<string, unknown> | undefined;
export function withCorsHeaders(response: Response, cors?: CorsOptions): Response;
export function handleCorsPreflight(request: Request, cors?: CorsOptions): Response;
export function buildWellKnownX402(config: X402GuardConfig, origin: string, options?: { payTo?: string; signingKeys?: SigningKeyDescriptor[] }): Record<string, unknown>;
export function buildWellKnownMcp(config: X402GuardConfig, origin: string): Record<string, unknown>;
export function buildOpenApiSpec(config: X402GuardConfig, origin: string): Record<string, unknown>;
export function buildLlmsTxt(config: X402GuardConfig, origin: string, options?: { signingKeys?: SigningKeyDescriptor[] }): string;
export function createDiscoveryRouter(config?: X402GuardConfig): (request: Request, options?: { payTo?: string; signingKeys?: SigningKeyDescriptor[] }) => Promise<Response | null>;

export function canonicalJson(value: unknown): string;
export function sha256Hex(input: string | Uint8Array): Promise<string>;
export function sha256Base64Url(input: string | Uint8Array): Promise<string>;
export function encodeJsonBase64(value: unknown): string;
export function decodeJsonBase64(input: string): unknown;
export function encodeJsonBase64Url(value: unknown): string;
export function decodeJsonBase64Url(input: string): unknown;
