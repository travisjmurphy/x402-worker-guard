import test from "node:test";
import assert from "node:assert/strict";
import {
  validatePayTo,
  resolvePayTo,
  paymentConfigUnavailableResponse,
  createX402Guard,
} from "../src/index.js";

const DUMMY_EVM = "0x1111111111111111111111111111111111111111";
const DUMMY_SOL = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";

test("validatePayTo rejects missing, empty, whitespace, placeholder, and malformed values", () => {
  assert.equal(validatePayTo(undefined).ok, false);
  assert.equal(validatePayTo(null).code, "missing");
  assert.equal(validatePayTo("").code, "empty");
  assert.equal(validatePayTo("   ").code, "empty");
  assert.equal(validatePayTo(` ${DUMMY_EVM}`).code, "whitespace");
  assert.equal(validatePayTo("YOUR_PAY_TO_ADDRESS").code, "placeholder");
  assert.equal(validatePayTo("0x1234").code, "malformed");
  assert.equal(validatePayTo("not-an-address").code, "malformed");
});

test("validatePayTo rejects zero and burn addresses by default", () => {
  assert.equal(validatePayTo("0x0000000000000000000000000000000000000000").code, "zero_address");
  assert.equal(validatePayTo("11111111111111111111111111111111").code, "zero_address");
  assert.equal(validatePayTo("0x000000000000000000000000000000000000dEaD").code, "burn_address");
  assert.equal(validatePayTo("0x000000000000000000000000000000000000dEaD", { allowBurn: true }).ok, true);
});

test("validatePayTo enforces network family matching", () => {
  assert.deepEqual(validatePayTo(DUMMY_EVM, { network: "eip155:8453" }), {
    ok: true,
    payTo: DUMMY_EVM,
    kind: "evm",
  });
  assert.deepEqual(validatePayTo(DUMMY_SOL, { network: "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp" }), {
    ok: true,
    payTo: DUMMY_SOL,
    kind: "solana",
  });
  assert.equal(validatePayTo(DUMMY_SOL, { network: "eip155:8453" }).code, "network_mismatch");
  assert.equal(validatePayTo(DUMMY_EVM, { network: "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp" }).code, "network_mismatch");
});

test("resolvePayTo and Worker guard fail closed with HTTP 503 and 0 facilitator calls", async () => {
  let facilitatorCalls = 0;
  const worker = createX402Guard({
    name: "test-worker",
    network: "eip155:8453",
    amount: "1000",
    facilitatorFetch: async () => {
      facilitatorCalls++;
      return new Response("{}", { status: 200 });
    },
    handler: async () => new Response(JSON.stringify({ ok: true }), { status: 200 }),
  });

  const badEnvs = [
    {},
    { X402_PAY_TO: "" },
    { X402_PAY_TO: "0x0000000000000000000000000000000000000000" },
    { X402_PAY_TO: "0x000000000000000000000000000000000000dEaD" },
    { X402_PAY_TO: "not-valid" },
  ];

  for (const env of badEnvs) {
    assert.equal(resolvePayTo(env, { network: "eip155:8453" }).ok, false);
    const res = await worker.fetch(new Request("https://example.test/api"), env);
    assert.equal(res.status, 503);
    const body = await res.json();
    assert.equal(body.error, "payment_config_unavailable");
    assert.equal(body.settled, false);
  }
  assert.equal(facilitatorCalls, 0);

  const direct = paymentConfigUnavailableResponse("missing");
  assert.equal(direct.status, 503);
});
