// Pure Web-Crypto Coinbase Developer Platform (CDP) Facilitator JWT signer & verifier.
// Supports Ed25519 (EdDSA) and ECDSA P-256 (ES256) keys with zero Node dependencies.

import {
  base64ToBytes,
  base64UrlToBytes,
  bytesToBase64Url,
  convertSec1P256ToPkcs8,
  decodeJsonBase64Url,
  encodeJsonBase64Url,
  isEd25519Pkcs8,
  pemToBytes,
  randomHex,
  utf8Encode,
  wrapEd25519PublicKeyToSpki,
  wrapEd25519SeedToPkcs8,
} from "./encoding.js";

function looksLikeJson(str) {
  const t = str.trim();
  return t.startsWith("{") && t.endsWith("}");
}

/**
 * Import a CDP API signing key into Web Crypto.
 * Supports:
 * - CryptoKey (Ed25519 or ECDSA P-256)
 * - JWK object or JSON string (OKP Ed25519 or EC P-256)
 * - PKCS#8 PEM ("BEGIN PRIVATE KEY") for Ed25519 or P-256
 * - SEC1 EC PEM ("BEGIN EC PRIVATE KEY") for P-256
 * - Raw base64/base64url Ed25519 key: 64-byte CDP keypair (seed || pubkey) or 32-byte seed
 */
export async function importCdpSigningKey(keySecret) {
  if (!keySecret) {
    throw new TypeError("CDP keySecret is required");
  }

  if (typeof CryptoKey !== "undefined" && keySecret instanceof CryptoKey) {
    const name = keySecret.algorithm?.name;
    if (name === "Ed25519") return { alg: "EdDSA", key: keySecret };
    if (name === "ECDSA" && keySecret.algorithm?.namedCurve === "P-256") {
      return { alg: "ES256", key: keySecret };
    }
    throw new TypeError(`Unsupported CryptoKey algorithm: ${name}`);
  }

  let secret = keySecret;
  if (typeof secret === "string" && looksLikeJson(secret)) {
    secret = JSON.parse(secret);
  }

  if (typeof secret === "object" && secret !== null && typeof secret.kty === "string") {
    if (secret.kty === "OKP" && secret.crv === "Ed25519") {
      const key = await crypto.subtle.importKey("jwk", secret, { name: "Ed25519" }, false, ["sign"]);
      return { alg: "EdDSA", key };
    }
    if (secret.kty === "EC" && secret.crv === "P-256") {
      const key = await crypto.subtle.importKey(
        "jwk",
        secret,
        { name: "ECDSA", namedCurve: "P-256" },
        false,
        ["sign"]
      );
      return { alg: "ES256", key };
    }
    throw new TypeError(`Unsupported JWK key type: ${secret.kty}/${secret.crv}`);
  }

  if (typeof secret !== "string") {
    throw new TypeError("CDP keySecret must be a string, JWK object, or CryptoKey");
  }

  const normalized = secret.replace(/\\n/g, "\n").trim();
  if (!normalized) {
    throw new TypeError("CDP keySecret is empty");
  }

  if (normalized.includes("-----BEGIN ")) {
    const { label, bytes } = pemToBytes(normalized);
    if (label === "EC PRIVATE KEY") {
      const pkcs8 = convertSec1P256ToPkcs8(bytes);
      const key = await crypto.subtle.importKey(
        "pkcs8",
        pkcs8,
        { name: "ECDSA", namedCurve: "P-256" },
        false,
        ["sign"]
      );
      return { alg: "ES256", key };
    }
    if (label === "PRIVATE KEY") {
      if (isEd25519Pkcs8(bytes)) {
        const key = await crypto.subtle.importKey("pkcs8", bytes, { name: "Ed25519" }, false, ["sign"]);
        return { alg: "EdDSA", key };
      }
      const key = await crypto.subtle.importKey(
        "pkcs8",
        bytes,
        { name: "ECDSA", namedCurve: "P-256" },
        false,
        ["sign"]
      );
      return { alg: "ES256", key };
    }
    throw new TypeError(`Unsupported PEM block label: ${label}`);
  }

  // Raw base64 or base64url Ed25519 key (CDP's 64-byte seed+pubkey or 32-byte seed)
  const raw = normalized.includes("-") || normalized.includes("_")
    ? base64UrlToBytes(normalized)
    : base64ToBytes(normalized);

  if (raw.byteLength === 64 || raw.byteLength === 32) {
    const seed = raw.byteLength === 64 ? raw.subarray(0, 32) : raw;
    const pkcs8 = wrapEd25519SeedToPkcs8(seed);
    const key = await crypto.subtle.importKey("pkcs8", pkcs8, { name: "Ed25519" }, false, ["sign"]);
    return { alg: "EdDSA", key };
  }

  throw new TypeError(`Unsupported CDP keySecret format (${raw.byteLength} raw bytes)`);
}

async function importCdpVerifyKey(publicKey, alg) {
  if (typeof CryptoKey !== "undefined" && publicKey instanceof CryptoKey) {
    return publicKey;
  }

  let pub = publicKey;
  if (typeof pub === "string" && looksLikeJson(pub)) {
    pub = JSON.parse(pub);
  }

  if (typeof pub === "object" && pub !== null && typeof pub.kty === "string") {
    if (pub.kty === "OKP" && pub.crv === "Ed25519") {
      const { d: _drop, ...pubOnly } = pub;
      return crypto.subtle.importKey("jwk", pubOnly, { name: "Ed25519" }, false, ["verify"]);
    }
    if (pub.kty === "EC" && pub.crv === "P-256") {
      const { d: _drop, ...pubOnly } = pub;
      return crypto.subtle.importKey(
        "jwk",
        pubOnly,
        { name: "ECDSA", namedCurve: "P-256" },
        false,
        ["verify"]
      );
    }
    throw new TypeError(`Unsupported JWK public key: ${pub.kty}/${pub.crv}`);
  }

  if (typeof pub === "string") {
    const normalized = pub.replace(/\\n/g, "\n").trim();
    if (normalized.includes("-----BEGIN ")) {
      const { bytes } = pemToBytes(normalized);
      if (alg === "EdDSA") {
        return crypto.subtle.importKey("spki", bytes, { name: "Ed25519" }, false, ["verify"]);
      }
      return crypto.subtle.importKey(
        "spki",
        bytes,
        { name: "ECDSA", namedCurve: "P-256" },
        false,
        ["verify"]
      );
    }
    const raw = normalized.includes("-") || normalized.includes("_")
      ? base64UrlToBytes(normalized)
      : base64ToBytes(normalized);
    if (alg === "EdDSA") {
      if (raw.byteLength === 32) {
        return crypto.subtle.importKey("spki", wrapEd25519PublicKeyToSpki(raw), { name: "Ed25519" }, false, ["verify"]);
      }
      if (raw.byteLength === 64) {
        return crypto.subtle.importKey(
          "spki",
          wrapEd25519PublicKeyToSpki(raw.subarray(32, 64)),
          { name: "Ed25519" },
          false,
          ["verify"]
        );
      }
      if (raw.byteLength === 44) {
        return crypto.subtle.importKey("spki", raw, { name: "Ed25519" }, false, ["verify"]);
      }
    }
  }

  throw new TypeError("Unsupported publicKey format for CDP JWT verification");
}

function buildUriClaim({ method = "POST", host, path, url }) {
  const m = String(method || "POST").toUpperCase();
  if (url) {
    const parsed = new URL(url);
    return `${m} ${parsed.host}${parsed.pathname}`;
  }
  if (!host) return undefined;
  const cleanHost = String(host).replace(/^https?:\/\//i, "").replace(/\/+$/, "");
  const cleanPath = path ? (String(path).startsWith("/") ? String(path) : "/" + String(path)) : "/";
  return `${m} ${cleanHost}${cleanPath}`;
}

/**
 * Create a signed CDP Facilitator JWT using pure Web Crypto.
 */
export async function createCdpJwt({
  keyId,
  keySecret,
  method = "POST",
  host,
  path,
  url,
  expiresInSeconds = 120,
  now,
  nonce,
} = {}) {
  if (typeof keyId !== "string" || !keyId.trim()) {
    throw new TypeError("CDP keyId (CDP_API_KEY_ID) is required");
  }
  if (!keySecret) {
    throw new TypeError("CDP keySecret (CDP_API_KEY_SECRET) is required");
  }

  const { alg, key } = await importCdpSigningKey(keySecret);
  const nbf = Number.isFinite(now) ? Math.floor(now) : Math.floor(Date.now() / 1000);
  const ttl = Number.isFinite(expiresInSeconds) && expiresInSeconds > 0 ? Math.floor(expiresInSeconds) : 120;

  const header = {
    alg,
    kid: keyId.trim(),
    typ: "JWT",
    nonce: nonce ?? randomHex(16),
  };

  const payload = {
    sub: keyId.trim(),
    iss: "cdp",
    nbf,
    exp: nbf + ttl,
  };

  const uri = buildUriClaim({ method, host, path, url });
  if (uri) payload.uri = uri;

  const signingInput = `${encodeJsonBase64Url(header)}.${encodeJsonBase64Url(payload)}`;
  const data = utf8Encode(signingInput);

  let sigBuffer;
  if (alg === "EdDSA") {
    sigBuffer = await crypto.subtle.sign({ name: "Ed25519" }, key, data);
  } else {
    // Web Crypto ECDSA produces raw IEEE P1363 (r || s, 64 bytes for P-256), which JWS ES256 requires.
    sigBuffer = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, data);
  }

  const signature = bytesToBase64Url(new Uint8Array(sigBuffer));
  const token = `${signingInput}.${signature}`;
  return { token, header, payload, alg };
}

/**
 * Create HTTP Authorization headers for a CDP Facilitator request.
 * Reads CDP_API_KEY_ID / CDP_API_KEY_SECRET strictly from passed options or Worker env.
 */
export async function createCdpAuthHeaders(options = {}) {
  const keyId = options.keyId ?? options.env?.CDP_API_KEY_ID;
  const keySecret = options.keySecret ?? options.env?.CDP_API_KEY_SECRET;
  const { token } = await createCdpJwt({
    keyId,
    keySecret,
    method: options.method ?? "POST",
    host: options.host,
    path: options.path,
    url: options.url,
    expiresInSeconds: options.expiresInSeconds,
    now: options.now,
    nonce: options.nonce,
  });
  return {
    Authorization: `Bearer ${token}`,
  };
}

/**
 * Verify a CDP Facilitator JWT cryptographically using Web Crypto.
 */
export async function verifyCdpJwt(token, publicKey, { expectedUri, expectedKeyId, now } = {}) {
  if (typeof token !== "string") {
    return { ok: false, error: "Token must be a string" };
  }
  const parts = token.split(".");
  if (parts.length !== 3) {
    return { ok: false, error: "JWT must have 3 dot-separated segments" };
  }
  const [headerB64u, payloadB64u, sigB64u] = parts;
  const header = decodeJsonBase64Url(headerB64u);
  const payload = decodeJsonBase64Url(payloadB64u);
  if (!header || !payload) {
    return { ok: false, error: "Malformed JWT header or payload" };
  }
  if (header.alg !== "EdDSA" && header.alg !== "ES256") {
    return { ok: false, header, payload, error: `Unsupported JWT alg: ${header.alg}` };
  }

  let verifyKey;
  try {
    verifyKey = await importCdpVerifyKey(publicKey, header.alg);
  } catch (err) {
    return { ok: false, header, payload, error: `Invalid public key: ${err.message}` };
  }

  const data = utf8Encode(`${headerB64u}.${payloadB64u}`);
  let sigBytes;
  try {
    sigBytes = base64UrlToBytes(sigB64u);
  } catch {
    return { ok: false, header, payload, error: "Invalid signature encoding" };
  }

  const algorithm = header.alg === "EdDSA"
    ? { name: "Ed25519" }
    : { name: "ECDSA", hash: "SHA-256" };

  const sigValid = await crypto.subtle.verify(algorithm, verifyKey, sigBytes, data);
  if (!sigValid) {
    return { ok: false, header, payload, error: "Invalid JWT signature" };
  }

  if (payload.iss !== "cdp") {
    return { ok: false, header, payload, error: `Unexpected iss: ${payload.iss}` };
  }
  if (expectedKeyId && (header.kid !== expectedKeyId || payload.sub !== expectedKeyId)) {
    return { ok: false, header, payload, error: "JWT kid/sub does not match expectedKeyId" };
  }
  if (expectedUri && payload.uri !== expectedUri) {
    return { ok: false, header, payload, error: `JWT uri '${payload.uri}' does not match expected '${expectedUri}'` };
  }

  const checkNow = Number.isFinite(now) ? Math.floor(now) : Math.floor(Date.now() / 1000);
  if (typeof payload.nbf === "number" && checkNow < payload.nbf - 5) {
    return { ok: false, header, payload, error: "JWT is not yet valid (nbf)" };
  }
  if (typeof payload.exp === "number" && checkNow >= payload.exp) {
    return { ok: false, header, payload, error: "JWT is expired (exp)" };
  }

  return { ok: true, header, payload };
}
