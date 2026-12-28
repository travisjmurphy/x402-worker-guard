// Pure Web-API encoding, canonical JSON, SHA-256, and minimal ASN.1/DER helpers.
// Zero Node-specific APIs: compatible with Cloudflare Workers (workerd) and Node 20+.

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: false });

export function utf8Encode(value) {
  if (value instanceof Uint8Array) return value;
  if (value instanceof ArrayBuffer) return new Uint8Array(value);
  return textEncoder.encode(String(value ?? ""));
}

export function utf8Decode(bytes) {
  if (typeof bytes === "string") return bytes;
  const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  return textDecoder.decode(view);
}

export function bytesToBase64(bytes) {
  const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let binary = "";
  const chunk = 0x8000;
  for (let i = 0; i < view.length; i += chunk) {
    binary += String.fromCharCode(...view.subarray(i, i + chunk));
  }
  return btoa(binary);
}

export function base64ToBytes(b64) {
  const cleaned = String(b64 ?? "").replace(/\s+/g, "");
  const binary = atob(cleaned);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export function bytesToBase64Url(bytes) {
  return bytesToBase64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function base64UrlToBytes(b64u) {
  const cleaned = String(b64u ?? "").replace(/\s+/g, "").replace(/-/g, "+").replace(/_/g, "/");
  const pad = cleaned.length % 4 === 0 ? "" : "=".repeat(4 - (cleaned.length % 4));
  return base64ToBytes(cleaned + pad);
}

export function encodeJsonBase64(value) {
  return bytesToBase64(utf8Encode(JSON.stringify(value)));
}

export function decodeJsonBase64(input) {
  if (typeof input !== "string") return null;
  const trimmed = input.trim();
  if (!trimmed) return null;
  if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
    try {
      return JSON.parse(trimmed);
    } catch {
      return null;
    }
  }
  try {
    const normalized = trimmed.replace(/-/g, "+").replace(/_/g, "/");
    const pad = normalized.length % 4 === 0 ? "" : "=".repeat(4 - (normalized.length % 4));
    const json = utf8Decode(base64ToBytes(normalized + pad));
    return JSON.parse(json);
  } catch {
    return null;
  }
}

export function encodeJsonBase64Url(value) {
  return bytesToBase64Url(utf8Encode(JSON.stringify(value)));
}

export function decodeJsonBase64Url(input) {
  if (typeof input !== "string") return null;
  const trimmed = input.trim();
  if (!trimmed) return null;
  try {
    return JSON.parse(utf8Decode(base64UrlToBytes(trimmed)));
  } catch {
    return null;
  }
}

export function bytesToHex(bytes) {
  const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let out = "";
  for (let i = 0; i < view.length; i++) {
    out += view[i].toString(16).padStart(2, "0");
  }
  return out;
}

export function hexToBytes(hex) {
  const clean = String(hex ?? "").replace(/^0x/i, "").trim();
  if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(clean)) {
    throw new TypeError("Invalid hex string");
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function randomHex(byteLength = 16) {
  const buf = new Uint8Array(byteLength);
  crypto.getRandomValues(buf);
  return bytesToHex(buf);
}

export function canonicalJson(value) {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return "[" + value.map((item) => (item === undefined ? "null" : canonicalJson(item))).join(",") + "]";
  }
  const keys = Object.keys(value).sort();
  const parts = [];
  for (const k of keys) {
    const v = value[k];
    if (v === undefined) continue;
    parts.push(JSON.stringify(k) + ":" + canonicalJson(v));
  }
  return "{" + parts.join(",") + "}";
}

export async function sha256Bytes(input) {
  const data = utf8Encode(input);
  const digest = await crypto.subtle.digest("SHA-256", data);
  return new Uint8Array(digest);
}

export async function sha256Hex(input) {
  return bytesToHex(await sha256Bytes(input));
}

export async function sha256Base64Url(input) {
  return bytesToBase64Url(await sha256Bytes(input));
}

export function pemToBytes(pem) {
  const normalized = String(pem ?? "").replace(/\\n/g, "\n").trim();
  const match = normalized.match(/-----BEGIN ([A-Z0-9 ]+)-----([\s\S]+?)-----END \1-----/);
  if (!match) {
    throw new TypeError("Invalid PEM format");
  }
  return {
    label: match[1].trim(),
    bytes: base64ToBytes(match[2]),
  };
}

export function bytesToPem(bytes, label) {
  const b64 = bytesToBase64(bytes);
  const lines = [];
  for (let i = 0; i < b64.length; i += 64) {
    lines.push(b64.slice(i, i + 64));
  }
  return `-----BEGIN ${label}-----\n${lines.join("\n")}\n-----END ${label}-----`;
}

export function concatBytes(...arrays) {
  let total = 0;
  for (const a of arrays) total += a.byteLength;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const a of arrays) {
    out.set(a, offset);
    offset += a.byteLength;
  }
  return out;
}

// Ed25519 PKCS#8 DER prefix (RFC 8410, OID 1.3.101.112)
const ED25519_PKCS8_PREFIX = new Uint8Array([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
  0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
]);

// Ed25519 SPKI DER prefix (RFC 8410, OID 1.3.101.112)
const ED25519_SPKI_PREFIX = new Uint8Array([
  0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65,
  0x70, 0x03, 0x21, 0x00,
]);

export function wrapEd25519SeedToPkcs8(seed) {
  if (!(seed instanceof Uint8Array) || seed.byteLength !== 32) {
    throw new TypeError("Ed25519 seed must be a 32-byte Uint8Array");
  }
  return concatBytes(ED25519_PKCS8_PREFIX, seed);
}

export function unwrapEd25519Pkcs8ToSeed(pkcs8) {
  const bytes = pkcs8 instanceof Uint8Array ? pkcs8 : new Uint8Array(pkcs8);
  if (bytes.byteLength !== 48) {
    throw new TypeError("Expected 48-byte Ed25519 PKCS#8 DER");
  }
  for (let i = 0; i < ED25519_PKCS8_PREFIX.length; i++) {
    if (bytes[i] !== ED25519_PKCS8_PREFIX[i]) {
      throw new TypeError("Invalid Ed25519 PKCS#8 prefix");
    }
  }
  return bytes.slice(16, 48);
}

export function wrapEd25519PublicKeyToSpki(rawPublicKey) {
  if (!(rawPublicKey instanceof Uint8Array) || rawPublicKey.byteLength !== 32) {
    throw new TypeError("Ed25519 public key must be a 32-byte Uint8Array");
  }
  return concatBytes(ED25519_SPKI_PREFIX, rawPublicKey);
}

export function unwrapEd25519SpkiToRaw(spki) {
  const bytes = spki instanceof Uint8Array ? spki : new Uint8Array(spki);
  if (bytes.byteLength !== 44) {
    throw new TypeError("Expected 44-byte Ed25519 SPKI DER");
  }
  for (let i = 0; i < ED25519_SPKI_PREFIX.length; i++) {
    if (bytes[i] !== ED25519_SPKI_PREFIX[i]) {
      throw new TypeError("Invalid Ed25519 SPKI prefix");
    }
  }
  return bytes.slice(12, 44);
}

export function isEd25519Pkcs8(bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.byteLength < 16) return false;
  // Check for OID 1.3.101.112 (06 03 2b 65 70) in AlgorithmIdentifier
  for (let i = 0; i <= Math.min(bytes.byteLength - 5, 20); i++) {
    if (
      bytes[i] === 0x06 &&
      bytes[i + 1] === 0x03 &&
      bytes[i + 2] === 0x2b &&
      bytes[i + 3] === 0x65 &&
      bytes[i + 4] === 0x70
    ) {
      return true;
    }
  }
  return false;
}

// Minimal ASN.1 DER reader/writer for SEC1 P-256 -> PKCS#8 conversion.
function readDerLength(bytes, offset) {
  if (offset >= bytes.length) throw new TypeError("Truncated DER length");
  const first = bytes[offset];
  if ((first & 0x80) === 0) {
    return { length: first, nextOffset: offset + 1 };
  }
  const numBytes = first & 0x7f;
  if (numBytes === 0 || numBytes > 4 || offset + 1 + numBytes > bytes.length) {
    throw new TypeError("Invalid DER length encoding");
  }
  let length = 0;
  for (let i = 0; i < numBytes; i++) {
    length = (length << 8) | bytes[offset + 1 + i];
  }
  return { length, nextOffset: offset + 1 + numBytes };
}

function readDerTlv(bytes, offset) {
  if (offset >= bytes.length) throw new TypeError("Truncated DER tag");
  const tag = bytes[offset];
  const { length, nextOffset } = readDerLength(bytes, offset + 1);
  const end = nextOffset + length;
  if (end > bytes.length) throw new TypeError("DER element exceeds buffer");
  return {
    tag,
    value: bytes.subarray(nextOffset, end),
    raw: bytes.subarray(offset, end),
    end,
  };
}

function encodeDerLength(len) {
  if (len < 0x80) return new Uint8Array([len]);
  const bytes = [];
  let n = len;
  while (n > 0) {
    bytes.unshift(n & 0xff);
    n >>>= 8;
  }
  return new Uint8Array([0x80 | bytes.length, ...bytes]);
}

function encodeDerTlv(tag, value) {
  return concatBytes(new Uint8Array([tag]), encodeDerLength(value.byteLength), value);
}

// AlgorithmIdentifier for ECDSA P-256:
// SEQUENCE { OID 1.2.840.10045.2.1 (ecPublicKey), OID 1.2.840.10045.3.1.7 (prime256v1) }
const P256_ALGO_ID = new Uint8Array([
  0x30, 0x13,
  0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
  0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
]);

/**
 * Convert a SEC1 ECPrivateKey DER ("BEGIN EC PRIVATE KEY") for P-256
 * into a PKCS#8 PrivateKeyInfo DER accepted by Web Crypto importKey("pkcs8").
 */
export function convertSec1P256ToPkcs8(sec1Bytes) {
  const bytes = sec1Bytes instanceof Uint8Array ? sec1Bytes : new Uint8Array(sec1Bytes);
  const seq = readDerTlv(bytes, 0);
  if (seq.tag !== 0x30) throw new TypeError("SEC1 key must be a DER SEQUENCE");

  let pos = 0;
  const ver = readDerTlv(seq.value, pos);
  if (ver.tag !== 0x02 || ver.value.length !== 1 || ver.value[0] !== 1) {
    throw new TypeError("SEC1 key must have version INTEGER 1");
  }
  pos = ver.end;

  const privOctet = readDerTlv(seq.value, pos);
  if (privOctet.tag !== 0x04 || privOctet.value.length === 0 || privOctet.value.length > 32) {
    throw new TypeError("SEC1 P-256 privateKey must be an OCTET STRING of up to 32 bytes");
  }
  pos = privOctet.end;

  // Pad private key to 32 bytes if leading zero was stripped
  let privKey32 = privOctet.value;
  if (privKey32.length < 32) {
    const padded = new Uint8Array(32);
    padded.set(privKey32, 32 - privKey32.length);
    privKey32 = padded;
  }

  let pubKeyTagged = null;
  while (pos < seq.value.length) {
    const elem = readDerTlv(seq.value, pos);
    if (elem.tag === 0xa1) {
      pubKeyTagged = elem.raw;
    }
    pos = elem.end;
  }

  const innerParts = [
    ver.raw,
    encodeDerTlv(0x04, privKey32),
  ];
  if (pubKeyTagged) innerParts.push(pubKeyTagged);
  const innerEcPrivateKey = encodeDerTlv(0x30, concatBytes(...innerParts));

  const pkcs8Version = new Uint8Array([0x02, 0x01, 0x00]);
  const pkcs8PrivateKey = encodeDerTlv(0x04, innerEcPrivateKey);
  return encodeDerTlv(0x30, concatBytes(pkcs8Version, P256_ALGO_ID, pkcs8PrivateKey));
}
