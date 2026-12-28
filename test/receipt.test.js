import test from "node:test";
import assert from "node:assert/strict";
import {
  generateReceiptKeyPair,
  exportPublicKeyDescriptor,
  signReceipt,
  verifySignedReceipt,
  sha256Hex,
} from "../src/index.js";

test("Ed25519 receipt signs, verifies, and binds request/response hashes", async () => {
  const kp = await generateReceiptKeyPair();
  const reqBody = JSON.stringify({ query: "hello" });
  const resBody = JSON.stringify({ answer: 42 });

  const signed = await signReceipt(
    {
      route: "/v1/query",
      method: "POST",
      requestHash: await sha256Hex(reqBody),
      responseHash: await sha256Hex(resBody),
      timestamp: "2026-12-28T07:00:00.000Z",
      amount: "1000",
      network: "eip155:8453",
      payTo: "0x1111111111111111111111111111111111111111",
      txOrNonce: "0x" + "ab".repeat(32),
    },
    kp.privateKeyPem,
    { kid: kp.kid }
  );

  assert.ok(signed.receiptHeader);
  assert.ok(signed.signatureHeader);
  assert.equal(signed.receipt.kid, kp.kid);

  // Verify with raw public key, JWK, and descriptor derived from private PEM
  const derivedDesc = await exportPublicKeyDescriptor(kp.privateKeyPem);
  assert.equal(derivedDesc.publicKey, kp.publicKey);
  assert.equal(derivedDesc.kid, kp.kid);

  for (const pub of [kp.publicKey, kp.publicJwk, derivedDesc]) {
    const v = await verifySignedReceipt(signed.receiptHeader, signed.signatureHeader, pub, {
      expectedRequestBody: reqBody,
      expectedResponseBody: resBody,
      expectedRoute: "/v1/query",
      expectedPayTo: "0x1111111111111111111111111111111111111111",
      expectedNetwork: "eip155:8453",
      expectedAmount: "1000",
    });
    assert.equal(v.ok, true, v.error);
    assert.equal(v.receipt.route, "/v1/query");
  }

  // Reject tampered response body
  const badBody = await verifySignedReceipt(signed.receiptHeader, signed.signatureHeader, kp.publicKey, {
    expectedResponseBody: JSON.stringify({ answer: 999 }),
  });
  assert.equal(badBody.ok, false);

  // Reject tampered receipt header
  const badReceipt = await verifySignedReceipt(
    signed.receiptHeader.slice(0, -2) + "AA",
    signed.signatureHeader,
    kp.publicKey
  );
  assert.equal(badReceipt.ok, false);

  // Reject wrong public key
  const otherKp = await generateReceiptKeyPair();
  const wrongKey = await verifySignedReceipt(signed.receiptHeader, signed.signatureHeader, otherKp.publicKey);
  assert.equal(wrongKey.ok, false);
});
