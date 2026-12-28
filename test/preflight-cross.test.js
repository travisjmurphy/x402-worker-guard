import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { existsSync } from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import {
  createX402Guard,
  generateReceiptKeyPair,
  verifySignedReceipt,
  encodeJsonBase64,
  RECEIPT_HEADER,
  RECEIPT_SIG_HEADER,
} from "../src/index.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const preflightEntry = path.resolve(here, "../../x402-preflight/src/index.js");

const DUMMY_PAY_TO = "0x1111111111111111111111111111111111111111";
const DUMMY_PAYER = "0x2222222222222222222222222222222222222222";
const DUMMY_TX = "0x" + "ef".repeat(32);

function startWorkerServer(worker, env) {
  return new Promise((resolve) => {
    const server = http.createServer(async (req, res) => {
      const chunks = [];
      for await (const chunk of req) chunks.push(chunk);
      const bodyBuf = Buffer.concat(chunks);
      const origin = `http://127.0.0.1:${server.address().port}`;
      const url = new URL(req.url, origin).toString();
      const headers = new Headers();
      for (const [k, v] of Object.entries(req.headers)) {
        if (v !== undefined) headers.set(k, Array.isArray(v) ? v.join(", ") : v);
      }
      const webReq = new Request(url, {
        method: req.method,
        headers,
        body: req.method === "GET" || req.method === "HEAD" ? undefined : bodyBuf,
      });
      const webRes = await worker.fetch(webReq, env);
      res.statusCode = webRes.status;
      webRes.headers.forEach((value, key) => res.setHeader(key, value));
      const out = Buffer.from(await webRes.arrayBuffer());
      res.end(out);
    });
    server.listen(0, "127.0.0.1", () => {
      resolve({
        server,
        origin: `http://127.0.0.1:${server.address().port}`,
      });
    });
  });
}

test("cross-verification with x402-preflight scores 100/100 discovery, Grade A badge, and conformant settlement", async (t) => {
  if (!existsSync(preflightEntry)) {
    t.skip("sibling x402-preflight repo not present in standalone checkout");
    return;
  }

  const preflight = await import(pathToFileURL(preflightEntry).href);
  const receiptKp = await generateReceiptKeyPair();

  const mockFacilitatorFetch = async (url) => {
    if (url.endsWith("/verify")) {
      return new Response(JSON.stringify({ isValid: true, payer: DUMMY_PAYER }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }
    if (url.endsWith("/settle")) {
      return new Response(
        JSON.stringify({
          success: true,
          transaction: DUMMY_TX,
          network: "eip155:8453",
          payer: DUMMY_PAYER,
        }),
        { status: 200, headers: { "content-type": "application/json" } }
      );
    }
    return new Response("not found", { status: 404 });
  };

  const worker = createX402Guard({
    name: "preflight-verified-worker",
    version: "1.0.0",
    description: "x402 Worker protected by x402-worker-guard",
    network: "eip155:8453",
    amount: "1000",
    facilitatorUrl: "https://mock.facilitator.local",
    facilitatorFetch: mockFacilitatorFetch,
    routes: [
      {
        path: "/v1/check",
        method: "GET",
        description: "Check an entity status",
        amount: "1000",
        validateRequest: (req) => {
          const u = new URL(req.url);
          if (u.searchParams.has("x402_preflight_invalid")) {
            return { ok: false, status: 400, error: "invalid_query_parameter" };
          }
          return { ok: true };
        },
        handler: async () =>
          new Response(JSON.stringify({ status: "clear", checked: true }), {
            status: 200,
            headers: { "content-type": "application/json" },
          }),
      },
    ],
  });

  const env = {
    X402_PAY_TO: DUMMY_PAY_TO,
    X402_RECEIPT_PRIVATE_KEY: receiptKp.privateKeyPem,
  };

  const { server, origin } = await startWorkerServer(worker, env);
  try {
    // 1. Run x402-preflight unpaid audit with discovery + free-error probe
    const audit = await preflight.auditEndpoint(`${origin}/v1/check`, {
      discover: true,
      checkFreeErrors: true,
    });

    assert.equal(audit.verdict, "pass", JSON.stringify(audit.checks, null, 2));
    assert.equal(audit.discovery.score, 100, JSON.stringify(audit.discovery.checks, null, 2));
    assert.equal(audit.freeErrors.outcome, "free-error");
    assert.equal(audit.freeErrors.status, 400);

    // 2. Confirm /llms.txt is also live and 200
    const llmsRes = await fetch(`${origin}/llms.txt`);
    assert.equal(llmsRes.status, 200);
    const llmsText = await llmsRes.text();
    assert.ok(llmsText.includes("/.well-known/x402.json"));

    // 3. Run x402-preflight Trust Badge generator -> Grade A, 100/100
    const badge = preflight.generateTrustBadge(audit);
    assert.equal(badge.json.grade, "A");
    assert.equal(badge.json.score, 100);
    assert.equal(badge.json.status, "verified");

    // 4. Execute a paid request and check settlement conformance with x402-preflight
    const paymentSig = encodeJsonBase64({ x402Version: 2, scheme: "exact", payload: { signature: "0x1234" } });
    const paidRes = await fetch(`${origin}/v1/check`, {
      headers: { "PAYMENT-SIGNATURE": paymentSig },
    });
    assert.equal(paidRes.status, 200);
    const paidBody = await paidRes.text();

    const conformance = preflight.checkSettlementConformance({
      status: paidRes.status,
      headers: paidRes.headers,
      body: paidBody,
      expectedNetwork: "eip155:8453",
      expectedPayTo: DUMMY_PAY_TO,
      expectJson: true,
    });
    assert.equal(conformance.conformant, true, JSON.stringify(conformance.checks, null, 2));
    assert.equal(conformance.checks.filter((c) => c.status === "fail").length, 0);

    // 5. Verify Ed25519 signed receipt against public key discovered at /.well-known/x402.json
    const wk = await (await fetch(`${origin}/.well-known/x402.json`)).json();
    const receiptCheck = await verifySignedReceipt(
      paidRes.headers.get(RECEIPT_HEADER),
      paidRes.headers.get(RECEIPT_SIG_HEADER),
      wk.signingKeys[0],
      {
        expectedResponseBody: paidBody,
        expectedRoute: "/v1/check",
        expectedPayTo: DUMMY_PAY_TO,
        expectedNetwork: "eip155:8453",
        expectedAmount: "1000",
      }
    );
    assert.equal(receiptCheck.ok, true, receiptCheck.error);
  } finally {
    await new Promise((r) => server.close(r));
  }
});
