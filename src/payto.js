// Fail-closed X402_PAY_TO address validation and HTTP 503 response helper.
// Pure Web APIs only; zero Node dependencies.

const EVM_RE = /^0x[0-9a-fA-F]{40}$/;
const SOLANA_RE = /^[1-9A-HJ-NP-Za-km-z]{32,44}$/;

const EVM_ZERO = "0x0000000000000000000000000000000000000000";
const SOLANA_ZERO = "11111111111111111111111111111111";

const EVM_BURN_SET = new Set([
  "0x000000000000000000000000000000000000dead",
  "0xdead000000000000000000000000000000000000",
  "0xdeaddeaddeaddeaddeaddeaddeaddeaddeaddead",
  "0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
  "0xffffffffffffffffffffffffffffffffffffffff",
]);

const PLACEHOLDER_RE = /(your_|placeholder|example|changeme|replace_me|todo|<|>)/i;

export function isEvmAddress(value) {
  return typeof value === "string" && EVM_RE.test(value);
}

export function isSolanaAddress(value) {
  return typeof value === "string" && SOLANA_RE.test(value);
}

export function isZeroAddress(value) {
  if (typeof value !== "string") return false;
  return value.toLowerCase() === EVM_ZERO || value === SOLANA_ZERO;
}

export function isBurnAddress(value) {
  if (typeof value !== "string") return false;
  return EVM_BURN_SET.has(value.toLowerCase());
}

export function networkFamily(network) {
  if (typeof network !== "string" || !network) return null;
  const n = network.trim().toLowerCase();
  if (n.startsWith("eip155:")) return "evm";
  if (n.startsWith("solana:")) return "solana";
  if (
    n === "base" || n === "base-sepolia" || n === "ethereum" || n === "sepolia" ||
    n === "polygon" || n === "polygon-amoy" || n === "arbitrum" || n === "arbitrum-sepolia" ||
    n === "optimism" || n === "optimism-sepolia" || n === "avalanche" || n === "avalanche-fuji"
  ) {
    return "evm";
  }
  if (n === "solana" || n === "solana-mainnet" || n === "solana-devnet") {
    return "solana";
  }
  return null;
}

/**
 * Validate a payout address fail-closed.
 * Rejects missing, empty, whitespace-padded, placeholder, malformed, zero,
 * and (by default) burn addresses, plus network-family mismatches.
 */
export function validatePayTo(value, { network, allowBurn = false } = {}) {
  if (value === undefined || value === null) {
    return { ok: false, code: "missing", reason: "X402_PAY_TO is unset" };
  }
  if (typeof value !== "string") {
    return { ok: false, code: "invalid_type", reason: "X402_PAY_TO must be a string" };
  }
  if (value.length === 0 || value.trim().length === 0) {
    return { ok: false, code: "empty", reason: "X402_PAY_TO is empty" };
  }
  if (value !== value.trim() || /\s/.test(value)) {
    return { ok: false, code: "whitespace", reason: "X402_PAY_TO must not contain whitespace" };
  }
  if (PLACEHOLDER_RE.test(value)) {
    return { ok: false, code: "placeholder", reason: "X402_PAY_TO looks like a placeholder value" };
  }

  let kind = null;
  if (isEvmAddress(value)) kind = "evm";
  else if (isSolanaAddress(value)) kind = "solana";
  else {
    return {
      ok: false,
      code: "malformed",
      reason: "X402_PAY_TO is not a valid EVM (0x + 40 hex) or Solana base58 address",
    };
  }

  if (isZeroAddress(value)) {
    return { ok: false, code: "zero_address", reason: "X402_PAY_TO must not be the zero address" };
  }
  if (!allowBurn && isBurnAddress(value)) {
    return { ok: false, code: "burn_address", reason: "X402_PAY_TO must not be a burn address" };
  }

  const expectedFamily = networkFamily(network);
  if (expectedFamily && expectedFamily !== kind) {
    return {
      ok: false,
      code: "network_mismatch",
      reason: `X402_PAY_TO is a ${kind} address but network '${network}' requires ${expectedFamily}`,
    };
  }

  return { ok: true, payTo: value, kind };
}

/**
 * Resolve X402_PAY_TO from config or Worker env and validate fail-closed.
 */
export function resolvePayTo(env, config = {}) {
  const raw = config.payTo !== undefined ? config.payTo : env?.X402_PAY_TO;
  return validatePayTo(raw, {
    network: config.network,
    allowBurn: config.allowBurn === true,
  });
}

/**
 * Standard fail-closed HTTP 503 response when X402_PAY_TO is missing or invalid.
 * Guarantees $0 settled.
 */
export function paymentConfigUnavailableResponse(reason = "Payment configuration unavailable") {
  return new Response(
    JSON.stringify({
      error: "payment_config_unavailable",
      settled: false,
      message: reason,
    }),
    {
      status: 503,
      headers: {
        "content-type": "application/json; charset=utf-8",
        "cache-control": "no-store",
      },
    }
  );
}
