# x402-worker-guard Specification

## 1. Runtime Purity
All modules under `src/` use strictly standard Web APIs (`Request`, `Response`, `Headers`, `URL`, `fetch`, `crypto.subtle`, `crypto.getRandomValues`, `TextEncoder`, `TextDecoder`, `btoa`, `atob`). No `node:*` imports, `Buffer`, `process.env`, or CommonJS `require()` are permitted in `src/`.

## 2. Fail-Closed `X402_PAY_TO` Matrix
Before returning HTTP `402` or calling any facilitator, `resolvePayTo(env, config)` validates the payout address:
- Rejects `undefined`, `null`, non-string, empty, whitespace-containing, or placeholder strings.
- Validates EVM (`0x` + 40 hex chars) or Solana (32–44 base58 chars).
- Rejects zero addresses (`0x000...000`, `1111...1111`).
- Rejects known EVM burn addresses (`0x...dEaD`, `0xdead...0000`, `0xeeee...`, `0xffff...`) unless `allowBurn: true`.
- Enforces address family matches the configured network family (`eip155:*` -> EVM, `solana:*` -> Solana).
- On failure, returns HTTP `503` JSON `{ error: "payment_config_unavailable", settled: false, message }` with `Cache-Control: no-store`.

## 3. Post-Fetch Settlement Flow
1. `OPTIONS` -> `204 No Content` with CORS headers.
2. Discovery routes (`/.well-known/x402.json`, `/.well-known/mcp.json`, `/openapi.json`, `/llms.txt`) -> `200 OK` with CORS headers.
3. Fail-closed `X402_PAY_TO` check -> `503` if invalid.
4. Optional `validateRequest(request.clone(), env, ctx)` -> returns `400`/`422` free if invalid.
5. Absent or malformed `PAYMENT-SIGNATURE` / `X-PAYMENT` -> `402` with base64 `PAYMENT-REQUIRED` header and JSON body (`x402Version: 2`).
6. `POST ${facilitatorUrl}/verify` (with CDP JWT `Authorization: Bearer ...` when `CDP_API_KEY_ID` & `CDP_API_KEY_SECRET` are present). Failure -> `402` (`handler` not called, `/settle` not called).
7. Execute `handler(request, env, ctx)`.
8. Usability gate: `status` in `200..299`, non-empty trimmed body, not HTML, and valid `JSON.parse` (unless `allowNonJson: true`). Failure -> `503` `{ error: "upstream_unusable_response", settled: false }` (`/settle` not called).
9. `POST ${facilitatorUrl}/settle`. Failure -> `503` `{ error: "settlement_failed", settled: false }` (paid body withheld).
10. Return handler `2xx` response with:
    - `PAYMENT-RESPONSE`: base64 JSON `{ success: true, transaction, network, payer, payTo }`
    - `X-X402-Receipt` and `X-X402-Receipt-Sig` (when Ed25519 signing key is configured)
    - CORS headers including `Access-Control-Expose-Headers`.

## 4. Ed25519 Signed Receipt Format
- Header `X-X402-Receipt`: base64url-encoded UTF-8 canonical JSON (lexicographically sorted keys, no extra whitespace) of:
  ```json
  {
    "amount": "1000",
    "kid": "ed25519_...",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0x...",
    "payer": "0x...",
    "requestHash": "<sha256-hex-of-request-body-bytes>",
    "responseHash": "<sha256-hex-of-response-body-bytes>",
    "route": "/v1/check",
    "timestamp": "2026-12-28T07:00:00.000Z",
    "txOrNonce": "0x...",
    "version": "x402-worker-guard/receipt/1"
  }
  ```
- Header `X-X402-Receipt-Sig`: base64url-encoded 64-byte Ed25519 signature over the exact UTF-8 canonical JSON bytes.
- Verification: decode `X-X402-Receipt`, re-canonicalize, verify Ed25519 signature against the public key published in `/.well-known/x402.json#signingKeys`, and compare `sha256Hex(responseBody)` to `receipt.responseHash`.

## 5. CDP Facilitator JWT Format
- Header: `{ alg: "EdDSA" | "ES256", kid: keyId, typ: "JWT", nonce: <32-char random hex> }`
- Payload: `{ sub: keyId, iss: "cdp", nbf, exp: nbf + expiresInSeconds, uri: "<METHOD> <host><path>" }`
- Supported key inputs:
  - Ed25519: 64-byte CDP base64 keypair (`seed || pubkey`), 32-byte raw seed, PKCS#8 PEM, JWK, `CryptoKey`.
  - ES256 (P-256): PKCS#8 PEM (`BEGIN PRIVATE KEY`), SEC1 EC PEM (`BEGIN EC PRIVATE KEY`, converted to PKCS#8 DER in pure JS), JWK, `CryptoKey`.

## 6. Discovery & CORS Headers
- `/.well-known/x402.json`: `x402Version: 2`, `resources[]`, optional `signingKeys[]`
- `/.well-known/mcp.json`: MCP HTTP tool manifest referencing x402 discovery
- `/openapi.json`: OpenAPI `3.1.0` document covering `200`, `402`, and `503`
- `/llms.txt`: Plain-text agent discovery summary
- `Access-Control-Expose-Headers`: `PAYMENT-REQUIRED, PAYMENT-RESPONSE, X-PAYMENT-RESPONSE, X-X402-Receipt, X-X402-Receipt-Sig`
