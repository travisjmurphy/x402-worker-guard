import test from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import {
  createCdpJwt,
  createCdpAuthHeaders,
  verifyCdpJwt,
  generateReceiptKeyPair,
} from "../src/index.js";
import {
  base64UrlToBytes,
  bytesToBase64,
  concatBytes,
} from "../src/encoding.js";

test("CDP JWT signs and verifies with Ed25519 64-byte CDP base64 keypair (seed||pubkey)", async () => {
  const kp = await generateReceiptKeyPair();
  const seed = base64UrlToBytes(kp.privateKeySeed);
  const pub = base64UrlToBytes(kp.publicKey);
  const cdp64Base64 = bytesToBase64(concatBytes(seed, pub));

  const now = 1_750_000_000;
  const { token, header, payload, alg } = await createCdpJwt({
    keyId: "test-ed25519-key-id",
    keySecret: cdp64Base64,
    method: "POST",
    host: "api.cdp.coinbase.com",
    path: "/platform/v2/x402/settle",
    now,
  });

  assert.equal(alg, "EdDSA");
  assert.equal(header.alg, "EdDSA");
  assert.equal(header.kid, "test-ed25519-key-id");
  assert.equal(header.typ, "JWT");
  assert.match(header.nonce, /^[0-9a-f]{32}$/);
  assert.equal(payload.iss, "cdp");
  assert.equal(payload.sub, "test-ed25519-key-id");
  assert.equal(payload.uri, "POST api.cdp.coinbase.com/platform/v2/x402/settle");

  const verified = await verifyCdpJwt(token, kp.publicKey, {
    expectedUri: "POST api.cdp.coinbase.com/platform/v2/x402/settle",
    expectedKeyId: "test-ed25519-key-id",
    now: now + 10,
  });
  assert.equal(verified.ok, true);

  // Also verify using 64-byte secret's public half
  const verifiedFrom64 = await verifyCdpJwt(token, cdp64Base64, { now: now + 10 });
  assert.equal(verifiedFrom64.ok, true);
});

test("CDP JWT signs and verifies with Ed25519 PKCS#8 PEM and 32-byte seed", async () => {
  const kp = await generateReceiptKeyPair();
  const now = 1_750_000_000;

  for (const secret of [kp.privateKeyPem, kp.privateKeySeed]) {
    const res = await createCdpJwt({
      keyId: "test-ed-pem",
      keySecret: secret,
      url: "https://api.cdp.coinbase.com/platform/v2/x402/verify",
      method: "POST",
      now,
    });
    assert.equal(res.alg, "EdDSA");
    const v = await verifyCdpJwt(res.token, kp.publicJwk, {
      expectedUri: "POST api.cdp.coinbase.com/platform/v2/x402/verify",
      now: now + 5,
    });
    assert.equal(v.ok, true);
  }
});

test("CDP JWT signs and verifies with ES256 P-256 PKCS#8 PEM, SEC1 EC PEM, and JWK", async () => {
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const pkcs8Pem = privateKey.export({ type: "pkcs8", format: "pem" });
  const sec1Pem = privateKey.export({ type: "sec1", format: "pem" });
  const privJwk = privateKey.export({ format: "jwk" });
  const spkiPem = publicKey.export({ type: "spki", format: "pem" });
  const pubJwk = publicKey.export({ format: "jwk" });

  assert.match(sec1Pem, /-----BEGIN EC PRIVATE KEY-----/);
  assert.match(pkcs8Pem, /-----BEGIN PRIVATE KEY-----/);

  const now = 1_750_000_000;
  for (const secret of [pkcs8Pem, sec1Pem, privJwk]) {
    const res = await createCdpJwt({
      keyId: "test-es256-key",
      keySecret: secret,
      method: "POST",
      host: "api.cdp.coinbase.com",
      path: "/platform/v2/x402/settle",
      now,
    });
    assert.equal(res.alg, "ES256");
    const v1 = await verifyCdpJwt(res.token, spkiPem, {
      expectedUri: "POST api.cdp.coinbase.com/platform/v2/x402/settle",
      expectedKeyId: "test-es256-key",
      now: now + 10,
    });
    assert.equal(v1.ok, true, v1.error);

    const v2 = await verifyCdpJwt(res.token, pubJwk, { now: now + 10 });
    assert.equal(v2.ok, true, v2.error);
  }
});

test("createCdpAuthHeaders reads env keys and verifyCdpJwt rejects tampered/expired/wrong-uri tokens", async () => {
  const kp = await generateReceiptKeyPair();
  const now = 1_750_000_000;

  await assert.rejects(
    () => createCdpAuthHeaders({ env: {}, url: "https://api.cdp.coinbase.com/verify" }),
    /CDP_API_KEY_ID/
  );

  const headers = await createCdpAuthHeaders({
    env: {
      CDP_API_KEY_ID: "env-key-id",
      CDP_API_KEY_SECRET: kp.privateKeyPem,
    },
    url: "https://api.cdp.coinbase.com/platform/v2/x402/verify",
    method: "POST",
    now,
    expiresInSeconds: 60,
  });

  assert.ok(headers.Authorization.startsWith("Bearer "));
  const token = headers.Authorization.slice("Bearer ".length);

  // Valid
  assert.equal((await verifyCdpJwt(token, kp.publicKey, { now: now + 30 })).ok, true);
  // Expired
  assert.equal((await verifyCdpJwt(token, kp.publicKey, { now: now + 61 })).ok, false);
  // Wrong URI
  assert.equal(
    (await verifyCdpJwt(token, kp.publicKey, { now: now + 10, expectedUri: "POST api.cdp.coinbase.com/other" })).ok,
    false
  );
  // Tampered payload
  const [h, p, s] = token.split(".");
  const tampered = `${h}.${p.slice(0, -2)}AA.${s}`;
  assert.equal((await verifyCdpJwt(tampered, kp.publicKey, { now: now + 10 })).ok, false);
});
