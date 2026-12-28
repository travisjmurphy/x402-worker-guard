# x402-worker-guard

Zero-dependency, pure Web-Crypto / Web-Fetch Cloudflare Worker middleware for x402 APIs.

Completes the open-source x402 client + server trilogy:
- **[`x402-preflight`](https://github.com/travisjmurphy/x402-preflight)** — unpaid endpoint auditing, policy evaluation, settlement conformance, and trust badges
- **[`x402-spend-ledger`](https://github.com/travisjmurphy/x402-spend-ledger)** — local JSONL agent spend ledger, per-domain/daily budget enforcement, and Base RPC tx verification
- **`x402-worker-guard`** — fail-closed Cloudflare Worker server middleware that scores **100/100 discovery and Grade A** in `x402-preflight` out of the box

## Features

1. **Fail-closed `X402_PAY_TO` guard:** Rejects missing, empty, whitespace-padded, placeholder, malformed, zero, burn, or network-mismatched payout addresses with HTTP `503` and `$0` settled (facilitator is never called).
2. **Post-fetch settlement middleware:** Calls facilitator `/verify` upfront, runs your route handler, and calls `/settle` **only** when the handler returns HTTP `2xx` with a non-empty valid JSON body (unless `allowNonJson: true` is explicitly set). If your handler throws, returns non-2xx, returns empty/whitespace, returns truncated/invalid JSON, or returns an HTML error page, the middleware returns HTTP `503` with `$0` settled.
3. **Verifiable Ed25519 signed receipts (Web Crypto):** Signs canonical `{ route, requestHash, responseHash, timestamp, amount, network, payTo, txOrNonce }` into `X-X402-Receipt` and `X-X402-Receipt-Sig` headers, and auto-serves the Ed25519 public key at `/.well-known/x402.json`.
4. **Pure Web-Crypto CDP Facilitator JWT signer:** Generates `EdDSA` (Ed25519 64-byte CDP base64 keypair, 32-byte seed, PKCS#8 PEM, JWK) and `ES256` (P-256 PKCS#8 PEM, SEC1 `BEGIN EC PRIVATE KEY` PEM, JWK) Bearer JWTs using env-driven `CDP_API_KEY_ID` and `CDP_API_KEY_SECRET` — zero Node `crypto` dependencies, works directly in `workerd`.
5. **100/100 Discovery & CORS helper:** Auto-serves `/.well-known/x402.json`, `/.well-known/mcp.json`, `/openapi.json`, and `/llms.txt`, handles `OPTIONS` preflight, and sets `Access-Control-Expose-Headers: PAYMENT-REQUIRED, PAYMENT-RESPONSE, X-PAYMENT-RESPONSE, X-X402-Receipt, X-X402-Receipt-Sig`.

## Quickstart (Cloudflare Worker)

```js
import { createX402Guard } from "x402-worker-guard";

const worker = createX402Guard({
  name: "my-paid-api",
  version: "1.0.0",
  description: "Pay-per-call JSON API on Base",
  network: "eip155:8453", // Base mainnet (auto-selects canonical USDC + EIP-712 domain)
  facilitatorUrl: "https://api.cdp.coinbase.com/platform/v2/x402",
  routes: [
    {
      path: "/v1/lookup",
      method: "GET",
      amount: "1000", // $0.001 USDC (6 decimals)
      description: "Look up one record",
      validateRequest(request) {
        const q = new URL(request.url).searchParams.get("q");
        if (!q || q.length > 100) {
          // Rejected free (HTTP 400) before demanding payment
          return { ok: false, status: 400, error: "missing_or_invalid_q" };
        }
        return { ok: true };
      },
      async handler(request) {
        const q = new URL(request.url).searchParams.get("q");
        return new Response(JSON.stringify({ query: q, status: "ok" }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      },
    },
  ],
});

export default worker;
```

Required Worker secret/var:
- `X402_PAY_TO`: Your EVM or Solana payout address (fail-closed HTTP 503 if unset or invalid).

Optional Worker secrets:
- `CDP_API_KEY_ID` and `CDP_API_KEY_SECRET`: Automatically signs CDP Facilitator `/verify` and `/settle` requests with a short-lived Web-Crypto JWT.
- `X402_RECEIPT_PRIVATE_KEY`: Ed25519 private key (PKCS#8 PEM, 32-byte seed, or JWK) to sign `X-X402-Receipt` / `X-X402-Receipt-Sig` and auto-publish the matching public key at `/.well-known/x402.json`.
- `X402_FACILITATOR_URL`: Overrides the default facilitator URL.

## Standalone CDP Facilitator JWT Usage

```js
import { createCdpAuthHeaders } from "x402-worker-guard";

const headers = await createCdpAuthHeaders({
  env, // reads env.CDP_API_KEY_ID and env.CDP_API_KEY_SECRET
  method: "POST",
  url: "https://api.cdp.coinbase.com/platform/v2/x402/settle",
});
// => { Authorization: "Bearer eyJ..." }
```

## Standalone Ed25519 Receipt Verification

Clients (including `x402-preflight` and `x402-spend-ledger` workflows) can fetch the seller's public key from `/.well-known/x402.json` and verify both the Ed25519 signature and the SHA-256 binding to the exact response body:

```js
import { verifySignedReceipt, RECEIPT_HEADER, RECEIPT_SIG_HEADER } from "x402-worker-guard";

const manifest = await (await fetch("https://api.example.com/.well-known/x402.json")).json();
const bodyText = await paidResponse.text();

const check = await verifySignedReceipt(
  paidResponse.headers.get(RECEIPT_HEADER),
  paidResponse.headers.get(RECEIPT_SIG_HEADER),
  manifest.signingKeys[0],
  { expectedResponseBody: bodyText }
);
```

## Threat Model & Guarantees

| Failure Mode | Behavior | Settled |
|---|---|---|
| `X402_PAY_TO` missing, empty, placeholder, zero, burn, or wrong chain | HTTP `503` `payment_config_unavailable` (facilitator not called) | `$0` |
| Malformed caller input caught by `validateRequest` | HTTP `400` / `422` before `402` | `$0` |
| Missing or unparseable `PAYMENT-SIGNATURE` / `X-PAYMENT` | HTTP `402` with v2 `PAYMENT-REQUIRED` | `$0` |
| Facilitator `/verify` returns `isValid: false` or errors | HTTP `402` (handler never runs, `/settle` never called) | `$0` |
| Route handler throws, returns non-2xx, empty body, invalid JSON, or HTML | HTTP `503` `upstream_unusable_response` (`/settle` never called) | `$0` |
| Facilitator `/settle` fails or returns `success: false` | HTTP `503` `settlement_failed` (paid response withheld) | `$0` |
| Handler returns 2xx valid JSON and `/settle` succeeds | HTTP `2xx` with `PAYMENT-RESPONSE`, optional Ed25519 receipt, CORS | Paid |

## Development & Verification

```bash
npm test
npm run lint
npm run secret-scan
```

`npm run lint` runs syntax checks, verifies zero runtime dependencies, and enforces `workerd`-purity on `src/` (rejecting any `node:` import, `Buffer`, `process.`, or `require(`).

## License

MIT — Copyright (c) 2026 Travis Murphy / LOUD τZU.
