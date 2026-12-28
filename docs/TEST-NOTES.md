# Test Notes — x402-worker-guard

## Commands Run
- `npm test` (`node --test test/*.test.js`)
- `npm run lint` (`node scripts/check.js` — syntax check, zero runtime deps, `workerd`-purity on `src/`)
- `npm run secret-scan` (`node scripts/secret-scan.js`)
- `tsc --strict --noEmit --target ES2022 --module ESNext --lib ES2022,DOM,DOM.Iterable types/index.d.ts`

## Coverage Summary
- **`test/payto.test.js`**: Unset, empty, whitespace, placeholder, malformed, EVM/Solana zero, EVM burn (`allowBurn` default false vs true), network-family mismatch, and fail-closed Worker HTTP `503` with 0 facilitator calls.
- **`test/cdp-jwt.test.js`**: Pure Web-Crypto JWT signing and cryptographic verification for Ed25519 (64-byte CDP base64 keypair, 32-byte seed, PKCS#8 PEM, JWK) and ES256 (P-256 PKCS#8 PEM, SEC1 `BEGIN EC PRIVATE KEY` PEM, JWK), env-driven `createCdpAuthHeaders`, and rejection of missing keys, tampered tokens, wrong URI, and expired tokens.
- **`test/receipt.test.js`**: Ed25519 keypair generation, public key descriptor derivation from private PEM, canonical receipt signing, verification with raw key/JWK/descriptor, request/response SHA-256 binding, and rejection of tampered bodies, tampered receipts, and wrong keys.
- **`test/guard.test.js`**: OPTIONS preflight, unpaid `402` v2 `PAYMENT-REQUIRED` + EIP-712 `extra` + CORS expose headers, full paid flow with CDP JWT verification + Ed25519 receipt verified via `/.well-known/x402.json`, post-fetch settlement refusing to call `/settle` on handler 500/throw/empty/whitespace/invalid JSON/HTML, `/verify` failure skipping handler & `/settle`, and `/settle` failure withholding paid data.
- **`test/discovery.test.js`**: v1-to-CAIP-2 network normalization, canonical USDC defaults, `Vary: Origin` CORS handling, GET/HEAD for all 4 discovery endpoints, 404 fallback, POST request-body receipt binding, v1 `X-PAYMENT` header, malformed payment header, and `allowNonJson: true`.
- **`test/preflight-cross.test.js`**: Live local HTTP integration test running `x402-preflight` (`auditEndpoint`, `generateTrustBadge`, `checkSettlementConformance`) directly against a `createX402Guard` Worker — verified **100/100 discovery score**, **Grade A (100/100) verified trust badge**, **free HTTP 400 error check pass**, **0 failed settlement conformance checks**, and **Ed25519 receipt verification against `/.well-known/x402.json`**.
