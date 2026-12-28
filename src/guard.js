// Cloudflare Worker x402 guard middleware:
// 1. Fail-closed X402_PAY_TO validation (HTTP 503, $0 settled)
// 2. Post-fetch settlement (/verify upfront, handler runs, /settle ONLY on 2xx valid JSON)
// 3. Verifiable Ed25519 signed receipts (X-X402-Receipt + X-X402-Receipt-Sig)
// 4. Web-Crypto CDP Facilitator JWT auth (env-driven CDP_API_KEY_ID / CDP_API_KEY_SECRET)
// 5. 100/100 Discovery manifests + CORS headers

import { createCdpAuthHeaders } from "./cdp-jwt.js";
import {
  createDiscoveryRouter,
  getDefaultAsset,
  getDefaultExtra,
  handleCorsPreflight,
  normalizeNetwork,
  withCorsHeaders,
} from "./discovery.js";
import {
  decodeJsonBase64,
  encodeJsonBase64,
  randomHex,
  sha256Hex,
  utf8Decode,
} from "./encoding.js";
import { paymentConfigUnavailableResponse, resolvePayTo } from "./payto.js";
import {
  exportPublicKeyDescriptor,
  RECEIPT_HEADER,
  RECEIPT_SIG_HEADER,
  signReceipt,
} from "./receipt.js";

const DEFAULT_FACILITATOR_URL = "https://x402.org/facilitator";

function jsonResponse(body, status, extraHeaders = {}, cors = {}) {
  const headers = new Headers({
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store",
    ...extraHeaders,
  });
  return withCorsHeaders(new Response(JSON.stringify(body), { status, headers }), cors);
}

function matchRoute(config, request) {
  const url = new URL(request.url);
  if (Array.isArray(config.routes) && config.routes.length > 0) {
    for (const r of config.routes) {
      const methodMatch = !r.method || r.method === "*" || String(r.method).toUpperCase() === request.method.toUpperCase();
      const pathMatch = r.path instanceof RegExp ? r.path.test(url.pathname) : r.path === url.pathname;
      if (methodMatch && pathMatch) return r;
    }
    return null;
  }
  return {
    path: config.path || url.pathname,
    method: config.method || request.method,
    description: config.description || "Paid x402 endpoint",
    amount: config.amount,
    network: config.network,
    asset: config.asset,
    scheme: config.scheme,
    maxTimeoutSeconds: config.maxTimeoutSeconds,
    extra: config.extra,
    payTo: config.payTo,
    allowNonJson: config.allowNonJson,
    validateRequest: config.validateRequest,
    handler: config.handler,
  };
}

function buildPaymentRequirement(route, config, payTo) {
  const network = normalizeNetwork(route.network ?? config.network ?? "eip155:8453");
  const asset = route.asset ?? config.asset ?? getDefaultAsset(network);
  const amount = String(route.amount ?? config.amount ?? "1000");
  const scheme = route.scheme ?? config.scheme ?? "exact";
  const maxTimeoutSeconds = route.maxTimeoutSeconds ?? config.maxTimeoutSeconds ?? 300;
  const extra = route.extra ?? config.extra ?? getDefaultExtra(network);

  const req = {
    scheme,
    network,
    amount,
    asset,
    payTo,
    maxTimeoutSeconds,
  };
  if (extra) req.extra = extra;
  return req;
}

function buildPaymentRequiredPayload(requestUrl, route, config, payTo) {
  const requirement = buildPaymentRequirement(route, config, payTo);
  return {
    x402Version: 2,
    error: "Payment required",
    resource: {
      url: requestUrl,
      description: route.description || config.description || "Paid x402 endpoint",
      mimeType: "application/json",
    },
    accepts: [requirement],
  };
}

async function callFacilitator(facilitatorUrl, endpointPath, body, { fetchImpl, cdpAuth, env }) {
  const targetUrl = String(facilitatorUrl).replace(/\/+$/, "") + endpointPath;
  const headers = {
    "content-type": "application/json",
    accept: "application/json",
  };

  const cdpKeyId = (typeof cdpAuth === "object" && cdpAuth?.keyId) || env?.CDP_API_KEY_ID;
  const cdpKeySecret = (typeof cdpAuth === "object" && cdpAuth?.keySecret) || env?.CDP_API_KEY_SECRET;
  const shouldUseCdp = cdpAuth !== false && Boolean(cdpKeyId && cdpKeySecret);

  if (shouldUseCdp) {
    const authHeaders = await createCdpAuthHeaders({
      keyId: cdpKeyId,
      keySecret: cdpKeySecret,
      method: "POST",
      url: targetUrl,
    });
    Object.assign(headers, authHeaders);
  }

  let res;
  try {
    res = await fetchImpl(targetUrl, {
      method: "POST",
      headers,
      body: JSON.stringify(body),
    });
  } catch (err) {
    return { ok: false, error: `Facilitator network error: ${err?.message || String(err)}` };
  }

  let parsed = null;
  try {
    parsed = await res.json();
  } catch {
    parsed = null;
  }

  if (!res.ok) {
    return {
      ok: false,
      status: res.status,
      data: parsed,
      error: parsed?.error || parsed?.invalidReason || `Facilitator HTTP ${res.status}`,
    };
  }
  return { ok: true, status: res.status, data: parsed };
}

function isUsableResponse(status, contentType, bodyText, { allowNonJson = false } = {}) {
  if (typeof status !== "number" || status < 200 || status >= 300) {
    return { ok: false, reason: `Handler returned HTTP ${status}` };
  }
  const trimmed = bodyText.replace(/^\uFEFF/, "").trim();
  if (!trimmed) {
    return { ok: false, reason: "Handler returned an empty or whitespace-only body" };
  }
  const ct = String(contentType || "").toLowerCase();
  if (/text\/html|application\/xhtml/.test(ct) || /^\s*(<!doctype\s+html|<html[\s>])/i.test(trimmed)) {
    return { ok: false, reason: "Handler returned HTML instead of an API payload" };
  }
  if (!allowNonJson) {
    try {
      JSON.parse(trimmed);
    } catch {
      return { ok: false, reason: "Handler response body is not valid JSON" };
    }
  }
  return { ok: true };
}

/**
 * Create a Cloudflare Worker x402 guard middleware.
 */
export function createX402Guard(config = {}) {
  const discoveryRouter = config.discovery === false ? null : createDiscoveryRouter(config);

  async function resolveSigningKeys(env) {
    const pubInput = config.receiptPublicKey ?? config.receiptSigningKey ?? env?.X402_RECEIPT_PRIVATE_KEY;
    if (!pubInput) return [];
    try {
      const desc = await exportPublicKeyDescriptor(pubInput, { kid: config.receiptKeyId });
      return desc ? [desc] : [];
    } catch {
      return [];
    }
  }

  async function handleFetch(request, env = {}, ctx) {
    const cors = config.cors || {};

    // 1. CORS Preflight
    if (request.method === "OPTIONS") {
      return handleCorsPreflight(request, cors);
    }

    // 2. Discovery routes (/.well-known/x402.json, /.well-known/mcp.json, /openapi.json, /llms.txt)
    if (discoveryRouter) {
      const payToCheck = resolvePayTo(env, config);
      const signingKeys = await resolveSigningKeys(env);
      const discoveryRes = await discoveryRouter(request, {
        payTo: payToCheck.ok ? payToCheck.payTo : undefined,
        signingKeys,
      });
      if (discoveryRes) return discoveryRes;
    }

    // 3. Route matching
    const route = matchRoute(config, request);
    if (!route) {
      if (typeof config.fallbackHandler === "function") {
        const res = await config.fallbackHandler(request, env, ctx);
        return withCorsHeaders(res, cors);
      }
      return jsonResponse({ error: "not_found", settled: false }, 404, {}, cors);
    }

    const handler = route.handler ?? config.handler;
    if (typeof handler !== "function") {
      return jsonResponse({ error: "handler_not_configured", settled: false }, 500, {}, cors);
    }

    // 4. Fail-closed X402_PAY_TO validation (never calls facilitator, $0 settled)
    const payToResult = resolvePayTo(env, {
      payTo: route.payTo !== undefined ? route.payTo : config.payTo,
      network: route.network ?? config.network ?? "eip155:8453",
      allowBurn: config.allowBurn === true,
    });
    if (!payToResult.ok) {
      return withCorsHeaders(paymentConfigUnavailableResponse(payToResult.reason), cors);
    }
    const payTo = payToResult.payTo;

    // 5. Free validation hook BEFORE demanding payment (so malformed requests get 400/422 free)
    const validator = route.validateRequest ?? config.validateRequest;
    if (typeof validator === "function") {
      const probeReq = request.clone();
      const validation = await validator(probeReq, env, ctx);
      if (validation instanceof Response) {
        return withCorsHeaders(validation, cors);
      }
      if (validation && validation.ok === false) {
        return jsonResponse(
          {
            error: validation.error || "invalid_request",
            settled: false,
            ...(validation.details ? { details: validation.details } : {}),
          },
          validation.status || 400,
          {},
          cors
        );
      }
    }

    // Build canonical x402 v2 payment requirements for this request
    const paymentRequiredPayload = buildPaymentRequiredPayload(request.url, route, config, payTo);
    const paymentRequiredHeader = encodeJsonBase64(paymentRequiredPayload);
    const requirement = paymentRequiredPayload.accepts[0];

    // 6. Check for payment header (v2 PAYMENT-SIGNATURE or v1 X-PAYMENT)
    const rawPaymentHeader =
      request.headers.get("payment-signature") ||
      request.headers.get("x-payment");

    if (!rawPaymentHeader) {
      return jsonResponse(
        paymentRequiredPayload,
        402,
        { "PAYMENT-REQUIRED": paymentRequiredHeader },
        cors
      );
    }

    const paymentPayload = decodeJsonBase64(rawPaymentHeader);
    if (!paymentPayload || typeof paymentPayload !== "object") {
      return jsonResponse(
        {
          ...paymentRequiredPayload,
          error: "invalid_payment_header",
          settled: false,
        },
        402,
        { "PAYMENT-REQUIRED": paymentRequiredHeader },
        cors
      );
    }

    const facilitatorUrl =
      config.facilitatorUrl ||
      env?.X402_FACILITATOR_URL ||
      DEFAULT_FACILITATOR_URL;
    const fetchImpl = config.facilitatorFetch || fetch;

    // 7A. Verify payment authorization upfront via facilitator /verify
    const verifyRes = await callFacilitator(
      facilitatorUrl,
      "/verify",
      {
        x402Version: 2,
        paymentPayload,
        paymentRequirements: requirement,
      },
      { fetchImpl, cdpAuth: config.cdpAuth, env }
    );

    if (!verifyRes.ok || verifyRes.data?.isValid !== true) {
      return jsonResponse(
        {
          ...paymentRequiredPayload,
          error: "payment_verification_failed",
          settled: false,
          invalidReason: verifyRes.data?.invalidReason || verifyRes.error || "invalid_payment",
        },
        402,
        { "PAYMENT-REQUIRED": paymentRequiredHeader },
        cors
      );
    }

    // Capture request body bytes for signed receipt binding (before handler consumes body)
    const reqClone = request.clone();
    const requestBodyBytes =
      request.method === "GET" || request.method === "HEAD"
        ? new Uint8Array(0)
        : new Uint8Array(await reqClone.arrayBuffer());

    // 7B. Execute route handler BEFORE settling payment
    let handlerResponse;
    try {
      handlerResponse = await handler(request, env, ctx);
    } catch (err) {
      return jsonResponse(
        {
          error: "upstream_handler_error",
          settled: false,
          message: err?.message || "Handler threw an exception",
        },
        503,
        {},
        cors
      );
    }

    if (!(handlerResponse instanceof Response)) {
      return jsonResponse(
        {
          error: "upstream_unusable_response",
          settled: false,
          message: "Handler did not return a Response",
        },
        503,
        {},
        cors
      );
    }

    // 7C. Inspect handler response usability: ONLY settle on 2xx with non-empty valid JSON
    const responseBytes = new Uint8Array(await handlerResponse.arrayBuffer());
    const responseText = utf8Decode(responseBytes);
    const contentType = handlerResponse.headers.get("content-type") || "";
    const usable = isUsableResponse(handlerResponse.status, contentType, responseText, {
      allowNonJson: route.allowNonJson === true,
    });

    if (!usable.ok) {
      return jsonResponse(
        {
          error: "upstream_unusable_response",
          settled: false,
          upstreamStatus: handlerResponse.status,
          reason: usable.reason,
        },
        503,
        {},
        cors
      );
    }

    // 7D. Settle payment ONLY after handler produced a usable 2xx response
    const settleRes = await callFacilitator(
      facilitatorUrl,
      "/settle",
      {
        x402Version: 2,
        paymentPayload,
        paymentRequirements: requirement,
      },
      { fetchImpl, cdpAuth: config.cdpAuth, env }
    );

    if (!settleRes.ok || settleRes.data?.success !== true) {
      return jsonResponse(
        {
          error: "settlement_failed",
          settled: false,
          reason: settleRes.data?.errorReason || settleRes.error || "facilitator_settlement_failed",
        },
        503,
        {},
        cors
      );
    }

    // 7E. Attach standard PAYMENT-RESPONSE + optional Ed25519 signed receipt + CORS
    const settlement = {
      success: true,
      transaction: settleRes.data.transaction || settleRes.data.txHash || "",
      network: settleRes.data.network || requirement.network,
      payer: settleRes.data.payer || verifyRes.data?.payer || undefined,
      payTo,
    };
    const finalHeaders = new Headers(handlerResponse.headers);
    finalHeaders.set("PAYMENT-RESPONSE", encodeJsonBase64(settlement));

    const signingKey = config.receiptSigningKey ?? env?.X402_RECEIPT_PRIVATE_KEY;
    if (signingKey) {
      const urlObj = new URL(request.url);
      const signingDesc = await exportPublicKeyDescriptor(signingKey, { kid: config.receiptKeyId }).catch(() => null);
      const signed = await signReceipt(
        {
          route: urlObj.pathname,
          method: request.method,
          requestHash: await sha256Hex(requestBodyBytes),
          responseHash: await sha256Hex(responseBytes),
          timestamp: new Date().toISOString(),
          amount: requirement.amount,
          network: requirement.network,
          payTo,
          payer: settlement.payer,
          txOrNonce: settlement.transaction || randomHex(16),
        },
        signingKey,
        { kid: signingDesc?.kid ?? config.receiptKeyId }
      );
      finalHeaders.set(RECEIPT_HEADER, signed.receiptHeader);
      finalHeaders.set(RECEIPT_SIG_HEADER, signed.signatureHeader);
    }

    return withCorsHeaders(
      new Response(responseBytes, {
        status: handlerResponse.status,
        statusText: handlerResponse.statusText,
        headers: finalHeaders,
      }),
      cors
    );
  }

  return {
    fetch: handleFetch,
    buildPaymentRequired: (requestUrl, env = {}) => {
      const payToRes = resolvePayTo(env, config);
      if (!payToRes.ok) throw new Error(payToRes.reason);
      const route = Array.isArray(config.routes) && config.routes[0] ? config.routes[0] : config;
      return buildPaymentRequiredPayload(requestUrl, route, config, payToRes.payTo);
    },
  };
}
