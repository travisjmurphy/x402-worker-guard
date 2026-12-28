import test from "node:test";
import assert from "node:assert/strict";
import {
  createX402Guard,
  normalizeNetwork,
  getDefaultAsset,
  withCorsHeaders,
  encodeJsonBase64,
  verifySignedReceipt,
  RECEIPT_HEADER,
  RECEIPT_SIG_HEADER,
  generateReceiptKeyPair,
} from "../src/index.js";

const DUMMY_PAY_TO = "0x1111111111111111111111111111111111111111";
const DUMMY_PAYER = "0x2222222222222222222222222222222222222222";
const DUMMY_TX = "0x" + "aa".repeat(32);

test("normalizeNetwork and getDefaultAsset handle v1 aliases and CAIP-2 IDs", () => {
  assert.equal(normalizeNetwork("base"), "eip155:8453");
  assert.equal(normalizeNetwork("base-sepolia"), "eip155:84532");
  assert.equal(normalizeNetwork("solana"), "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp");
  assert.equal(getDefaultAsset("base"), "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
  assert.equal(getDefaultAsset("base-sepolia"), "0x036CbD53842c5426634e7929541eC2318f3dCF7e");
});

test("withCorsHeaders sets Vary: Origin for non-wildcard allowOrigin", () => {
  const res = withCorsHeaders(new Response("ok"), { allowOrigin: "https://app.example.test" });
  assert.equal(res.headers.get("access-control-allow-origin"), "https://app.example.test");
  assert.equal(res.headers.get("vary"), "Origin");
  assert.ok(res.headers.get("access-control-expose-headers").includes("X-X402-Receipt"));
});

test("discovery router serves all 4 manifests for GET and HEAD, and unmatched routes return 404", async () => {
  const worker = createX402Guard({
    name: "multi-route-api",
    version: "1.2.0",
    description: "Multi-route paid API",
    network: "base",
    routes: [
      {
        path: "/v1/alpha",
        method: "POST",
        amount: "2000",
        description: "Alpha query",
        handler: async () => new Response(JSON.stringify({ ok: true }), { status: 200 }),
      },
    ],
  });

  const env = { X402_PAY_TO: DUMMY_PAY_TO };
  for (const p of ["/.well-known/x402.json", "/.well-known/mcp.json", "/openapi.json", "/llms.txt"]) {
    const getRes = await worker.fetch(new Request(`https://api.example.test${p}`), env);
    assert.equal(getRes.status, 200, `GET ${p}`);
    const headRes = await worker.fetch(new Request(`https://api.example.test${p}`, { method: "HEAD" }), env);
    assert.equal(headRes.status, 200, `HEAD ${p}`);
    assert.equal(await headRes.text(), "");
  }

  const notFound = await worker.fetch(new Request("https://api.example.test/v1/unknown"), env);
  assert.equal(notFound.status, 404);
});

test("POST request body binding, v1 X-PAYMENT header, malformed header, and allowNonJson opt-in", async () => {
  const kp = await generateReceiptKeyPair();
  const mockFetch = async (url) => {
    if (url.endsWith("/verify")) {
      return new Response(JSON.stringify({ isValid: true, payer: DUMMY_PAYER }), { status: 200 });
    }
    return new Response(JSON.stringify({ success: true, transaction: DUMMY_TX, network: "eip155:8453", payer: DUMMY_PAYER }), { status: 200 });
  };

  const worker = createX402Guard({
    name: "post-and-text-api",
    network: "eip155:8453",
    facilitatorFetch: mockFetch,
    receiptSigningKey: kp.privateKeyPem,
    routes: [
      {
        path: "/v1/echo",
        method: "POST",
        amount: "1000",
        handler: async (req) => {
          const data = await req.json();
          return new Response(JSON.stringify({ echoed: data }), {
            status: 200,
            headers: { "content-type": "application/json" },
          });
        },
      },
      {
        path: "/v1/plain",
        method: "GET",
        amount: "500",
        allowNonJson: true,
        handler: async () => new Response("plain-ok", { status: 200, headers: { "content-type": "text/plain" } }),
      },
    ],
  });

  const env = { X402_PAY_TO: DUMMY_PAY_TO };
  const paymentSig = encodeJsonBase64({ x402Version: 1, scheme: "exact", payload: { sig: "0x1" } });

  // Malformed payment header -> 402
  const badHdr = await worker.fetch(
    new Request("https://api.example.test/v1/plain", { headers: { "PAYMENT-SIGNATURE": "!!!not-base64!!!" } }),
    env
  );
  assert.equal(badHdr.status, 402);

  // POST with v1 X-PAYMENT header + request/response body binding in Ed25519 receipt
  const reqBody = JSON.stringify({ input: "nova-scotia" });
  const postRes = await worker.fetch(
    new Request("https://api.example.test/v1/echo", {
      method: "POST",
      headers: { "content-type": "application/json", "X-PAYMENT": paymentSig },
      body: reqBody,
    }),
    env
  );
  assert.equal(postRes.status, 200);
  const resBody = await postRes.text();
  assert.deepEqual(JSON.parse(resBody), { echoed: { input: "nova-scotia" } });

  const verified = await verifySignedReceipt(
    postRes.headers.get(RECEIPT_HEADER),
    postRes.headers.get(RECEIPT_SIG_HEADER),
    kp.publicKey,
    { expectedRequestBody: reqBody, expectedResponseBody: resBody }
  );
  assert.equal(verified.ok, true, verified.error);

  // allowNonJson route settles and returns plain text
  const plainRes = await worker.fetch(
    new Request("https://api.example.test/v1/plain", { headers: { "PAYMENT-SIGNATURE": paymentSig } }),
    env
  );
  assert.equal(plainRes.status, 200);
  assert.equal(await plainRes.text(), "plain-ok");
});
