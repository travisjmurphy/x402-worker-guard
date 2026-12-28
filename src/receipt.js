// Pure Web-Crypto Ed25519 verifiable receipt signer and verifier.
// Compatible with Cloudflare Workers (workerd) and Node 20+.

import {
  base64ToBytes,
  base64UrlToBytes,
  bytesToBase64Url,
  bytesToPem,
  canonicalJson,
  decodeJsonBase64Url,
  pemToBytes,
  sha256Base64Url,
  sha256Hex,
  unwrapEd25519Pkcs8ToSeed,
  unwrapEd25519SpkiToRaw,
  utf8Encode,
  wrapEd25519PublicKeyToSpki,
  wrapEd25519SeedToPkcs8,
} from "./encoding.js";

export const RECEIPT_HEADER = "X-X402-Receipt";
export const RECEIPT_SIG_HEADER = "X-X402-Receipt-Sig";
export const RECEIPT_VERSION = "x402-worker-guard/receipt/1";

function looksLikeJson(str) {
  const t = str.trim();
  return t.startsWith("{") && t.endsWith("}");
}

/**
 * Generate a fresh Ed25519 keypair for signing x402 response receipts.
 */
export async function generateReceiptKeyPair() {
  const keyPair = await crypto.subtle.generateKey(
    { name: "Ed25519" },
    true,
    ["sign", "verify"]
  );
  const spki = new Uint8Array(await crypto.subtle.exportKey("spki", keyPair.publicKey));
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey("pkcs8", keyPair.privateKey));
  const publicJwk = await crypto.subtle.exportKey("jwk", keyPair.publicKey);
  const rawPub = unwrapEd25519SpkiToRaw(spki);
  const seed = unwrapEd25519Pkcs8ToSeed(pkcs8);
  const kid = "ed25519_" + (await sha256Base64Url(rawPub)).slice(0, 16);

  return {
    kid,
    alg: "Ed25519",
    publicKey: bytesToBase64Url(rawPub),
    spki: bytesToBase64Url(spki),
    publicJwk: {
      kty: publicJwk.kty,
      crv: publicJwk.crv,
      x: publicJwk.x,
    },
    privateKeyPem: bytesToPem(pkcs8, "PRIVATE KEY"),
    privateKeySeed: bytesToBase64Url(seed),
    keyPair,
  };
}

/**
 * Import an Ed25519 private signing key from CryptoKey, JWK, PKCS#8 PEM,
 * 32-byte seed (base64/base64url), or 64-byte seed+pubkey (base64/base64url).
 */
export async function importReceiptSigningKey(privateKey, { extractable = false } = {}) {
  if (!privateKey) throw new TypeError("Ed25519 privateKey is required");

  if (typeof CryptoKey !== "undefined" && privateKey instanceof CryptoKey) {
    if (privateKey.algorithm?.name !== "Ed25519") {
      throw new TypeError("CryptoKey must be Ed25519");
    }
    return privateKey;
  }

  let input = privateKey;
  if (typeof input === "string" && looksLikeJson(input)) {
    input = JSON.parse(input);
  }

  if (typeof input === "object" && input !== null) {
    if (input.keyPair?.privateKey) return input.keyPair.privateKey;
    if (input.privateKeyPem) return importReceiptSigningKey(input.privateKeyPem, { extractable });
    if (input.kty === "OKP" && input.crv === "Ed25519" && input.d) {
      return crypto.subtle.importKey("jwk", input, { name: "Ed25519" }, extractable, ["sign"]);
    }
  }

  if (typeof input !== "string") {
    throw new TypeError("Unsupported Ed25519 privateKey format");
  }

  const normalized = input.replace(/\\n/g, "\n").trim();
  if (normalized.includes("-----BEGIN ")) {
    const { bytes } = pemToBytes(normalized);
    return crypto.subtle.importKey("pkcs8", bytes, { name: "Ed25519" }, extractable, ["sign"]);
  }

  const raw = normalized.includes("-") || normalized.includes("_")
    ? base64UrlToBytes(normalized)
    : base64ToBytes(normalized);

  if (raw.byteLength === 48) {
    return crypto.subtle.importKey("pkcs8", raw, { name: "Ed25519" }, extractable, ["sign"]);
  }
  if (raw.byteLength === 32 || raw.byteLength === 64) {
    const seed = raw.byteLength === 64 ? raw.subarray(0, 32) : raw;
    return crypto.subtle.importKey(
      "pkcs8",
      wrapEd25519SeedToPkcs8(seed),
      { name: "Ed25519" },
      extractable,
      ["sign"]
    );
  }

  throw new TypeError(`Unsupported Ed25519 private key length (${raw.byteLength} bytes)`);
}

/**
 * Import an Ed25519 public verification key from CryptoKey, JWK, descriptor object,
 * SPKI PEM, 44-byte SPKI base64/base64url, or 32-byte raw public key base64/base64url.
 */
export async function importReceiptVerifyKey(publicKey) {
  if (!publicKey) throw new TypeError("Ed25519 publicKey is required");

  if (typeof CryptoKey !== "undefined" && publicKey instanceof CryptoKey) {
    if (publicKey.algorithm?.name !== "Ed25519") {
      throw new TypeError("CryptoKey must be Ed25519");
    }
    return publicKey;
  }

  let input = publicKey;
  if (typeof input === "string" && looksLikeJson(input)) {
    input = JSON.parse(input);
  }

  if (typeof input === "object" && input !== null) {
    if (input.keyPair?.publicKey) return input.keyPair.publicKey;
    if (input.jwk?.kty === "OKP") return importReceiptVerifyKey(input.jwk);
    if (input.publicJwk?.kty === "OKP") return importReceiptVerifyKey(input.publicJwk);
    if (typeof input.publicKey === "string") return importReceiptVerifyKey(input.publicKey);
    if (input.kty === "OKP" && input.crv === "Ed25519" && input.x) {
      const pubJwk = { kty: "OKP", crv: "Ed25519", x: input.x };
      return crypto.subtle.importKey("jwk", pubJwk, { name: "Ed25519" }, false, ["verify"]);
    }
  }

  if (typeof input !== "string") {
    throw new TypeError("Unsupported Ed25519 publicKey format");
  }

  const normalized = input.replace(/\\n/g, "\n").trim();
  if (normalized.includes("-----BEGIN ")) {
    const { bytes } = pemToBytes(normalized);
    return crypto.subtle.importKey("spki", bytes, { name: "Ed25519" }, false, ["verify"]);
  }

  const raw = normalized.includes("-") || normalized.includes("_")
    ? base64UrlToBytes(normalized)
    : base64ToBytes(normalized);

  if (raw.byteLength === 32) {
    return crypto.subtle.importKey("spki", wrapEd25519PublicKeyToSpki(raw), { name: "Ed25519" }, false, ["verify"]);
  }
  if (raw.byteLength === 44) {
    return crypto.subtle.importKey("spki", raw, { name: "Ed25519" }, false, ["verify"]);
  }

  throw new TypeError(`Unsupported Ed25519 public key length (${raw.byteLength} bytes)`);
}

/**
 * Derive a public signingKey descriptor suitable for /.well-known/x402.json
 * from either a public key or an extractable private key.
 */
export async function exportPublicKeyDescriptor(keyInput, { kid } = {}) {
  if (!keyInput) return null;

  if (typeof keyInput === "object" && !(typeof CryptoKey !== "undefined" && keyInput instanceof CryptoKey)) {
    if (typeof keyInput.publicKey === "string" && keyInput.jwk?.x) {
      return {
        kid: kid ?? keyInput.kid ?? ("ed25519_" + (await sha256Base64Url(base64UrlToBytes(keyInput.publicKey))).slice(0, 16)),
        alg: "Ed25519",
        publicKey: keyInput.publicKey,
        jwk: { kty: "OKP", crv: "Ed25519", x: keyInput.jwk.x },
      };
    }
    if (typeof keyInput.publicKey === "string" && keyInput.publicJwk?.x) {
      return {
        kid: kid ?? keyInput.kid ?? ("ed25519_" + (await sha256Base64Url(base64UrlToBytes(keyInput.publicKey))).slice(0, 16)),
        alg: "Ed25519",
        publicKey: keyInput.publicKey,
        jwk: { kty: "OKP", crv: "Ed25519", x: keyInput.publicJwk.x },
      };
    }
  }

  // Try importing as public key first; if that fails, import as extractable private key and read JWK .x
  let rawPub;
  try {
    const pubKey = await importReceiptVerifyKey(keyInput);
    const spki = new Uint8Array(await crypto.subtle.exportKey("spki", pubKey));
    rawPub = unwrapEd25519SpkiToRaw(spki);
  } catch {
    const privKey = await importReceiptSigningKey(keyInput, { extractable: true });
    const jwk = await crypto.subtle.exportKey("jwk", privKey);
    if (!jwk || !jwk.x) {
      throw new TypeError("Unable to derive Ed25519 public key from private key");
    }
    rawPub = base64UrlToBytes(jwk.x);
  }

  const pubB64u = bytesToBase64Url(rawPub);
  const derivedKid = kid ?? ("ed25519_" + (await sha256Base64Url(rawPub)).slice(0, 16));
  return {
    kid: derivedKid,
    alg: "Ed25519",
    publicKey: pubB64u,
    jwk: {
      kty: "OKP",
      crv: "Ed25519",
      x: pubB64u,
    },
  };
}

/**
 * Sign a canonical x402 response receipt with Ed25519.
 */
export async function signReceipt(payload, privateKey, { kid } = {}) {
  if (!payload || typeof payload !== "object") {
    throw new TypeError("Receipt payload object is required");
  }
  const required = ["route", "requestHash", "responseHash", "timestamp", "amount", "network", "payTo", "txOrNonce"];
  for (const field of required) {
    if (payload[field] === undefined || payload[field] === null || payload[field] === "") {
      throw new TypeError(`Receipt payload missing required field: ${field}`);
    }
  }

  const receipt = {
    version: RECEIPT_VERSION,
    route: String(payload.route),
    requestHash: String(payload.requestHash),
    responseHash: String(payload.responseHash),
    timestamp: String(payload.timestamp),
    amount: String(payload.amount),
    network: String(payload.network),
    payTo: String(payload.payTo),
    txOrNonce: String(payload.txOrNonce),
  };
  if (kid) receipt.kid = String(kid);
  if (payload.method) receipt.method = String(payload.method).toUpperCase();
  if (payload.payer) receipt.payer = String(payload.payer);

  const canonical = canonicalJson(receipt);
  const bytes = utf8Encode(canonical);
  const key = await importReceiptSigningKey(privateKey);
  const sigBuf = await crypto.subtle.sign({ name: "Ed25519" }, key, bytes);
  const sigBytes = new Uint8Array(sigBuf);

  const receiptHeader = bytesToBase64Url(bytes);
  const signatureHeader = bytesToBase64Url(sigBytes);

  return {
    receipt,
    signature: signatureHeader,
    receiptHeader,
    signatureHeader,
    headers: {
      [RECEIPT_HEADER]: receiptHeader,
      [RECEIPT_SIG_HEADER]: signatureHeader,
    },
  };
}

/**
 * Verify an Ed25519 signed receipt header pair (X-X402-Receipt + X-X402-Receipt-Sig)
 * and optionally bind request/response bodies and payment fields.
 */
export async function verifySignedReceipt(
  receiptHeader,
  signatureHeader,
  publicKey,
  {
    expectedResponseBody,
    expectedRequestBody,
    expectedRoute,
    expectedPayTo,
    expectedNetwork,
    expectedAmount,
  } = {}
) {
  const checks = [];
  if (typeof receiptHeader !== "string" || !receiptHeader.trim()) {
    return { ok: false, valid: false, receipt: null, checks, error: "Missing X-X402-Receipt header" };
  }
  if (typeof signatureHeader !== "string" || !signatureHeader.trim()) {
    return { ok: false, valid: false, receipt: null, checks, error: "Missing X-X402-Receipt-Sig header" };
  }

  const receipt = decodeJsonBase64Url(receiptHeader);
  if (!receipt || typeof receipt !== "object" || Array.isArray(receipt)) {
    return { ok: false, valid: false, receipt: null, checks, error: "Malformed X-X402-Receipt payload" };
  }

  let verifyKey;
  try {
    verifyKey = await importReceiptVerifyKey(publicKey);
  } catch (err) {
    return { ok: false, valid: false, receipt, checks, error: `Invalid public key: ${err.message}` };
  }

  let sigBytes;
  try {
    sigBytes = base64UrlToBytes(signatureHeader);
  } catch {
    return { ok: false, valid: false, receipt, checks, error: "Malformed X-X402-Receipt-Sig encoding" };
  }

  // Verify against canonical JSON of the decoded receipt
  const canonicalBytes = utf8Encode(canonicalJson(receipt));
  const sigValid = await crypto.subtle.verify({ name: "Ed25519" }, verifyKey, sigBytes, canonicalBytes);
  checks.push({ id: "signature", ok: sigValid });
  if (!sigValid) {
    return { ok: false, valid: false, receipt, checks, error: "Ed25519 receipt signature invalid" };
  }

  if (expectedResponseBody !== undefined) {
    const actualHash = await sha256Hex(expectedResponseBody);
    const match = actualHash === receipt.responseHash;
    checks.push({ id: "responseHash", ok: match });
    if (!match) {
      return { ok: false, valid: false, receipt, checks, error: "Response body hash does not match receipt.responseHash" };
    }
  }

  if (expectedRequestBody !== undefined) {
    const actualHash = await sha256Hex(expectedRequestBody);
    const match = actualHash === receipt.requestHash;
    checks.push({ id: "requestHash", ok: match });
    if (!match) {
      return { ok: false, valid: false, receipt, checks, error: "Request body hash does not match receipt.requestHash" };
    }
  }

  if (expectedRoute !== undefined) {
    const match = receipt.route === expectedRoute;
    checks.push({ id: "route", ok: match });
    if (!match) {
      return { ok: false, valid: false, receipt, checks, error: "Receipt route mismatch" };
    }
  }

  if (expectedPayTo !== undefined) {
    const match = receipt.payTo.startsWith("0x")
      ? receipt.payTo.toLowerCase() === String(expectedPayTo).toLowerCase()
      : receipt.payTo === String(expectedPayTo);
    checks.push({ id: "payTo", ok: match });
    if (!match) {
      return { ok: false, valid: false, receipt, checks, error: "Receipt payTo mismatch" };
    }
  }

  if (expectedNetwork !== undefined) {
    const match = receipt.network === expectedNetwork;
    checks.push({ id: "network", ok: match });
    if (!match) {
      return { ok: false, valid: false, receipt, checks, error: "Receipt network mismatch" };
    }
  }

  if (expectedAmount !== undefined) {
    const match = String(receipt.amount) === String(expectedAmount);
    checks.push({ id: "amount", ok: match });
    if (!match) {
      return { ok: false, valid: false, receipt, checks, error: "Receipt amount mismatch" };
    }
  }

  return { ok: true, valid: true, receipt, checks };
}
