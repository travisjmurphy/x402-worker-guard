import test from "node:test";
import assert from "node:assert/strict";
import {
  createX402Guard,
  generateReceiptKeyPair,
  verifySignedReceipt,
  verifyCdpJwt,
  encodeJsonBase64,
  decodeJsonBase64,
  RECEIPT_HEADER,
  RECEIPT_SIG_HEADER,
} from "../src/index.js";

const DUMMY_PAY_TO = "0x1111111111111111111111111111111111111111";
const DUMMY_PAYER = "0x2222222222222222222222222222222222222222";
const DUMMY_TX = "0x" + "cd".repeat(32);

function makeMockFacilitator({ verifyOk = true, settleOk = true, cdpPublicKey = null } = {}) {
  const calls = [];
  const fetchImpl = async (url, init) => {
    const auth = init?.headers?.Authorization || init?.headers?.authorization || null;
    if (cdpPublicKey) {
      assert.ok(auth && auth.startsWith("Bearer "), "Expected CDP Bearer JWT on facilitator call");
      const token = auth.slice("Bearer ".length);
      const parsedUrl = new URL(url);
      const v = await verifyCdpJwt(token, cdpPublicKey, {
        expectedUri: `POST ${parsedUrl.host}${parsedUrl.pathname}`,
      });
      assert.equal(v.ok, true, `CDP JWT verification failed: ${v.error}`);
    }
    const body = JSON.parse(init.body);
    calls.push({ url, auth, body });
    if (url.endsWith("/verify")) {
      return new Response(
        JSON.stringify(
          verifyOk
            ? { isValid: true, payer: DUMMY_PAYER }
            : { isValid: false, invalidReason: "bad_signature" }
        ),
        { status: 200, headers: { "content-type": "application/json" } }
      );
    }
    if (url.endsWith("/settle")) {
      return new Response(
        JSON.stringify(
          settleOk
            ? { success: true, transaction: DUMMY_TX, network: "eip155:8453", payer: DUMMY_PAYER }
            : { success: false, errorReason: "insufficient_funds" }
        ),
        { status: 200, headers: { "content-type": "application/json" } }
      );
    }
    return new Response("not found", { status: 404 });
  };
  return { calls, fetchImpl };
}

test("unpaid request returns 402 with x402 v2 PAYMENT-REQUIRED and CORS expose headers", async () => {
  const worker = createX402Guard({
    name: "demo-api",
    network: "eip155:8453",
    amount: "5000",
    path: "/v1/data",
    handler: async () => new Response(JSON.stringify({ ok: true }), { status: 200 }),
  });

  // OPTIONS preflight
  const optRes = await worker.fetch(new Request("https://api.example.test/v1/data", { method: "OPTIONS" }), {
    X402_PAY_TO: DUMMY_PAY_TO,
  });
  assert.equal(optRes.status, 204);
  assert.ok(optRes.headers.get("access-control-expose-headers").includes("PAYMENT-REQUIRED"));

  // Unpaid GET -> 402
  const res = await worker.fetch(new Request("https://api.example.test/v1/data"), {
    X402_PAY_TO: DUMMY_PAY_TO,
  });
  assert.equal(res.status, 402);
  const prHeader = res.headers.get("payment-required");
  assert.ok(prHeader);
  const pr = decodeJsonBase64(prHeader);
  assert.equal(pr.x402Version, 2);
  assert.equal(pr.accepts[0].network, "eip155:8453");
  assert.equal(pr.accepts[0].payTo, DUMMY_PAY_TO);
  assert.equal(pr.accepts[0].amount, "5000");
  assert.deepEqual(pr.accepts[0].extra, { name: "USD Coin", version: "2" });

  const expose = res.headers.get("access-control-expose-headers");
  assert.ok(expose.includes("PAYMENT-REQUIRED"));
  assert.ok(expose.includes("PAYMENT-RESPONSE"));
  assert.ok(expose.includes("X-X402-Receipt"));
  assert.ok(expose.includes("X-X402-Receipt-Sig"));
});

test("paid request verifies upfront, runs handler, settles on 200 JSON, attaches CDP JWT + Ed25519 receipt", async () => {
  const receiptKp = await generateReceiptKeyPair();
  const cdpKp = await generateReceiptKeyPair();
  const mock = makeMockFacilitator({ verifyOk: true, settleOk: true, cdpPublicKey: cdpKp.publicKey });

  const worker = createX402Guard({
    name: "signed-api",
    network: "eip155:8453",
    amount: "2500",
    path: "/v1/data",
    facilitatorUrl: "https://api.cdp.coinbase.com/platform/v2/x402",
    facilitatorFetch: mock.fetchImpl,
    handler: async () =>
      new Response(JSON.stringify({ result: "verified-data" }), {
        status: 200,
        headers: { "content-type": "application/json" },
      }),
  });

  const env = {
    X402_PAY_TO: DUMMY_PAY_TO,
    X402_RECEIPT_PRIVATE_KEY: receiptKp.privateKeyPem,
    CDP_API_KEY_ID: "cdp-test-key",
    CDP_API_KEY_SECRET: cdpKp.privateKeyPem,
  };

  // Fetch /.well-known/x402.json and confirm public key is served
  const wkRes = await worker.fetch(new Request("https://api.example.test/.well-known/x402.json"), env);
  assert.equal(wkRes.status, 200);
  const wk = await wkRes.json();
  assert.equal(wk.signingKeys.length, 1);
  assert.equal(wk.signingKeys[0].publicKey, receiptKp.publicKey);

  // Send paid request
  const paymentSig = encodeJsonBase64({ x402Version: 2, scheme: "exact", payload: { signature: "0xabc" } });
  const res = await worker.fetch(
    new Request("https://api.example.test/v1/data", {
      headers: { "PAYMENT-SIGNATURE": paymentSig },
    }),
    env
  );

  assert.equal(res.status, 200);
  assert.equal(mock.calls.length, 2);
  assert.ok(mock.calls[0].url.endsWith("/verify"));
  assert.ok(mock.calls[1].url.endsWith("/settle"));

  const pr = decodeJsonBase64(res.headers.get("payment-response"));
  assert.equal(pr.success, true);
  assert.equal(pr.transaction, DUMMY_TX);
  assert.equal(pr.payTo, DUMMY_PAY_TO);

  const bodyText = await res.text();
  assert.deepEqual(JSON.parse(bodyText), { result: "verified-data" });

  // Verify Ed25519 receipt using the public key fetched from /.well-known/x402.json!
  const verified = await verifySignedReceipt(
    res.headers.get(RECEIPT_HEADER),
    res.headers.get(RECEIPT_SIG_HEADER),
    wk.signingKeys[0],
    {
      expectedResponseBody: bodyText,
      expectedRoute: "/v1/data",
      expectedPayTo: DUMMY_PAY_TO,
      expectedNetwork: "eip155:8453",
      expectedAmount: "2500",
    }
  );
  assert.equal(verified.ok, true, verified.error);
});

test("post-fetch settlement NEVER settles on handler error, throw, empty body, invalid JSON, or HTML", async () => {
  const cases = [
    { name: "handler 500", handler: async () => new Response(JSON.stringify({ err: 1 }), { status: 500 }) },
    { name: "handler throws", handler: async () => { throw new Error("boom"); } },
    { name: "empty body", handler: async () => new Response("", { status: 200, headers: { "content-type": "application/json" } }) },
    { name: "whitespace body", handler: async () => new Response("   \n  ", { status: 200 }) },
    { name: "invalid JSON", handler: async () => new Response("{ truncated", { status: 200, headers: { "content-type": "application/json" } }) },
    { name: "HTML error page", handler: async () => new Response("<html><body>502 Bad Gateway</body></html>", { status: 200, headers: { "content-type": "text/html" } }) },
  ];

  const paymentSig = encodeJsonBase64({ x402Version: 2, scheme: "exact", payload: { signature: "0xabc" } });

  for (const tc of cases) {
    const mock = makeMockFacilitator({ verifyOk: true, settleOk: true });
    const worker = createX402Guard({
      network: "eip155:8453",
      amount: "1000",
      facilitatorFetch: mock.fetchImpl,
      handler: tc.handler,
    });
    const res = await worker.fetch(
      new Request("https://api.example.test/v1/data", { headers: { "PAYMENT-SIGNATURE": paymentSig } }),
      { X402_PAY_TO: DUMMY_PAY_TO }
    );
    assert.equal(res.status, 503, `case ${tc.name} should return 503`);
    const body = await res.json();
    assert.equal(body.settled, false, `case ${tc.name} must report settled: false`);
    const settleCalls = mock.calls.filter((c) => c.url.endsWith("/settle"));
    assert.equal(settleCalls.length, 0, `case ${tc.name} must NEVER call /settle`);
  }
});

test("verify failure rejects with 402 without running handler or settle; settle failure withholds paid data", async () => {
  const paymentSig = encodeJsonBase64({ x402Version: 2, scheme: "exact", payload: { signature: "0xbad" } });

  // Verify fails
  let handlerCalls = 0;
  const mockVerifyFail = makeMockFacilitator({ verifyOk: false, settleOk: true });
  const w1 = createX402Guard({
    network: "eip155:8453",
    amount: "1000",
    facilitatorFetch: mockVerifyFail.fetchImpl,
    handler: async () => {
      handlerCalls++;
      return new Response(JSON.stringify({ secret: true }), { status: 200 });
    },
  });
  const r1 = await w1.fetch(
    new Request("https://api.example.test/v1/data", { headers: { "PAYMENT-SIGNATURE": paymentSig } }),
    { X402_PAY_TO: DUMMY_PAY_TO }
  );
  assert.equal(r1.status, 402);
  assert.equal(handlerCalls, 0);
  assert.equal(mockVerifyFail.calls.filter((c) => c.url.endsWith("/settle")).length, 0);

  // Settle fails -> 503, paid data withheld
  const mockSettleFail = makeMockFacilitator({ verifyOk: true, settleOk: false });
  const w2 = createX402Guard({
    network: "eip155:8453",
    amount: "1000",
    facilitatorFetch: mockSettleFail.fetchImpl,
    handler: async () => new Response(JSON.stringify({ secret: "paid-only" }), { status: 200 }),
  });
  const r2 = await w2.fetch(
    new Request("https://api.example.test/v1/data", { headers: { "PAYMENT-SIGNATURE": paymentSig } }),
    { X402_PAY_TO: DUMMY_PAY_TO }
  );
  assert.equal(r2.status, 503);
  const body2 = await r2.json();
  assert.equal(body2.error, "settlement_failed");
  assert.equal(body2.settled, false);
  assert.equal(body2.secret, undefined);
});
