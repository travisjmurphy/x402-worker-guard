// 100/100 x402 Discovery manifests and CORS header helper.
// Pure Web APIs only; zero Node dependencies.

export const DEFAULT_EXPOSE_HEADERS =
  "PAYMENT-REQUIRED, PAYMENT-RESPONSE, X-PAYMENT-RESPONSE, X-X402-Receipt, X-X402-Receipt-Sig";
export const DEFAULT_ALLOW_HEADERS =
  "Content-Type, Authorization, PAYMENT-SIGNATURE, X-PAYMENT";
export const DEFAULT_ALLOW_METHODS = "GET, POST, PUT, PATCH, DELETE, OPTIONS";

export const V1_NETWORK_TO_CAIP2 = Object.freeze({
  base: "eip155:8453",
  "base-sepolia": "eip155:84532",
  ethereum: "eip155:1",
  "ethereum-mainnet": "eip155:1",
  mainnet: "eip155:1",
  sepolia: "eip155:11155111",
  polygon: "eip155:137",
  "polygon-mainnet": "eip155:137",
  "polygon-amoy": "eip155:80002",
  arbitrum: "eip155:42161",
  "arbitrum-one": "eip155:42161",
  "arbitrum-sepolia": "eip155:421614",
  optimism: "eip155:10",
  "optimism-mainnet": "eip155:10",
  "optimism-sepolia": "eip155:11155420",
  avalanche: "eip155:43114",
  "avalanche-fuji": "eip155:43113",
  solana: "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp",
  "solana-mainnet": "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp",
  "solana-devnet": "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1",
});

export const CANONICAL_USDC = Object.freeze({
  "eip155:8453": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
  "eip155:84532": "0x036CbD53842c5426634e7929541eC2318f3dCF7e",
  "eip155:1": "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
  "eip155:11155111": "0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238",
  "eip155:137": "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359",
  "eip155:42161": "0xaf88d065e77c8cC2239327C5EDb3A432268e5831",
  "eip155:10": "0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85",
  "eip155:43114": "0xB97EF9Ef8734C71904D8002F8b6Bc66Dd9c48a6E",
  "eip155:43113": "0x5425890298aed601595a70AB815c96711a31Bc65",
  "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp": "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
  "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1": "4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU",
});

export function normalizeNetwork(network = "eip155:8453") {
  const raw = String(network || "eip155:8453").trim();
  const lower = raw.toLowerCase();
  if (V1_NETWORK_TO_CAIP2[lower]) return V1_NETWORK_TO_CAIP2[lower];
  return raw;
}

export function getDefaultAsset(network) {
  const caip2 = normalizeNetwork(network);
  return CANONICAL_USDC[caip2] ?? null;
}

export function getDefaultExtra(network) {
  const caip2 = normalizeNetwork(network);
  if (caip2.startsWith("eip155:")) {
    return { name: "USD Coin", version: "2" };
  }
  return undefined;
}

/**
 * Attach x402-compliant CORS headers to a Response.
 * Never uses '*' in Access-Control-Expose-Headers so payment and receipt headers
 * remain readable in browser and credentialed contexts.
 */
export function withCorsHeaders(response, cors = {}) {
  const headers = new Headers(response.headers);
  const origin = cors.allowOrigin ?? "*";
  headers.set("Access-Control-Allow-Origin", origin);
  headers.set("Access-Control-Allow-Methods", cors.allowMethods ?? DEFAULT_ALLOW_METHODS);
  headers.set("Access-Control-Allow-Headers", cors.allowHeaders ?? DEFAULT_ALLOW_HEADERS);
  headers.set("Access-Control-Expose-Headers", cors.exposeHeaders ?? DEFAULT_EXPOSE_HEADERS);
  if (origin !== "*") {
    const existingVary = headers.get("Vary");
    if (!existingVary) headers.set("Vary", "Origin");
    else if (!existingVary.toLowerCase().includes("origin")) headers.set("Vary", `${existingVary}, Origin`);
  }
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

export function handleCorsPreflight(request, cors = {}) {
  const headers = new Headers();
  const origin = cors.allowOrigin ?? "*";
  headers.set("Access-Control-Allow-Origin", origin);
  headers.set("Access-Control-Allow-Methods", cors.allowMethods ?? DEFAULT_ALLOW_METHODS);
  headers.set("Access-Control-Allow-Headers", cors.allowHeaders ?? DEFAULT_ALLOW_HEADERS);
  headers.set("Access-Control-Expose-Headers", cors.exposeHeaders ?? DEFAULT_EXPOSE_HEADERS);
  headers.set("Access-Control-Max-Age", String(cors.maxAgeSeconds ?? 86400));
  return new Response(null, { status: 204, headers });
}

function normalizeRoutes(config) {
  if (Array.isArray(config.routes) && config.routes.length > 0) {
    return config.routes.map((r) => ({
      path: r.path || "/",
      method: String(r.method || "GET").toUpperCase(),
      description: r.description || config.description || "Paid x402 endpoint",
      amount: String(r.amount ?? config.amount ?? "1000"),
      network: normalizeNetwork(r.network ?? config.network ?? "eip155:8453"),
      asset: r.asset ?? config.asset ?? getDefaultAsset(r.network ?? config.network ?? "eip155:8453"),
      scheme: r.scheme ?? config.scheme ?? "exact",
      maxTimeoutSeconds: r.maxTimeoutSeconds ?? config.maxTimeoutSeconds ?? 300,
      extra: r.extra ?? config.extra ?? getDefaultExtra(r.network ?? config.network ?? "eip155:8453"),
      inputSchema: r.inputSchema,
      outputSchema: r.outputSchema,
      toolName: r.toolName,
    }));
  }
  const net = normalizeNetwork(config.network ?? "eip155:8453");
  return [
    {
      path: config.path || "/",
      method: String(config.method || "GET").toUpperCase(),
      description: config.description || "Paid x402 endpoint",
      amount: String(config.amount ?? "1000"),
      network: net,
      asset: config.asset ?? getDefaultAsset(net),
      scheme: config.scheme ?? "exact",
      maxTimeoutSeconds: config.maxTimeoutSeconds ?? 300,
      extra: config.extra ?? getDefaultExtra(net),
      inputSchema: config.inputSchema,
      outputSchema: config.outputSchema,
      toolName: config.toolName,
    },
  ];
}

export function buildWellKnownX402(config, origin, { payTo, signingKeys = [] } = {}) {
  const routes = normalizeRoutes(config);
  const resources = routes.map((r) => {
    const accept = {
      scheme: r.scheme,
      network: r.network,
      amount: r.amount,
      asset: r.asset,
      maxTimeoutSeconds: r.maxTimeoutSeconds,
    };
    if (payTo) accept.payTo = payTo;
    if (r.extra) accept.extra = r.extra;
    return {
      url: origin + r.path,
      path: r.path,
      method: r.method,
      description: r.description,
      mimeType: "application/json",
      accepts: [accept],
    };
  });

  const doc = {
    x402Version: 2,
    name: config.name || "x402-worker",
    version: config.version || "0.1.0",
    description: config.description || "x402-protected Cloudflare Worker API",
    resources,
  };
  if (signingKeys.length > 0) {
    doc.signingKeys = signingKeys;
  }
  return doc;
}

export function buildWellKnownMcp(config, origin) {
  const routes = normalizeRoutes(config);
  return {
    schemaVersion: "2025-03-26",
    name: config.name || "x402-worker",
    version: config.version || "0.1.0",
    description: config.description || "x402-protected Cloudflare Worker API",
    transport: {
      type: "http",
      baseUrl: origin,
    },
    authentication: {
      type: "x402",
      version: 2,
      discoveryUrl: origin + "/.well-known/x402.json",
    },
    tools: routes.map((r) => ({
      name: r.toolName || r.path.replace(/^\//, "").replace(/[^a-zA-Z0-9_-]+/g, "_") || "query",
      description: r.description,
      endpoint: {
        method: r.method,
        url: origin + r.path,
      },
      payment: {
        scheme: r.scheme,
        network: r.network,
        asset: r.asset,
        amount: r.amount,
      },
      inputSchema: r.inputSchema || { type: "object", properties: {} },
    })),
  };
}

export function buildOpenApiSpec(config, origin) {
  const routes = normalizeRoutes(config);
  const paths = {};
  for (const r of routes) {
    if (!paths[r.path]) paths[r.path] = {};
    const methodKey = r.method.toLowerCase();
    paths[r.path][methodKey] = {
      summary: r.description,
      responses: {
        "200": {
          description: "Paid JSON response with settlement and optional signed receipt headers",
          headers: {
            "PAYMENT-RESPONSE": {
              description: "Base64-encoded x402 v2 settlement response",
              schema: { type: "string" },
            },
            "X-X402-Receipt": {
              description: "Base64url-encoded canonical JSON receipt",
              schema: { type: "string" },
            },
            "X-X402-Receipt-Sig": {
              description: "Base64url-encoded Ed25519 signature over X-X402-Receipt",
              schema: { type: "string" },
            },
          },
          content: {
            "application/json": {
              schema: r.outputSchema || { type: "object" },
            },
          },
        },
        "402": {
          description: "Payment Required (x402 v2)",
          headers: {
            "PAYMENT-REQUIRED": {
              description: "Base64-encoded x402 v2 PaymentRequired object",
              schema: { type: "string" },
            },
          },
          content: {
            "application/json": {
              schema: { type: "object" },
            },
          },
        },
        "503": {
          description: "Service Unavailable (fail-closed; $0 settled)",
          content: {
            "application/json": {
              schema: {
                type: "object",
                properties: {
                  error: { type: "string" },
                  settled: { type: "boolean", enum: [false] },
                },
              },
            },
          },
        },
      },
    };
  }

  return {
    openapi: "3.1.0",
    info: {
      title: config.name || "x402-worker",
      version: config.version || "0.1.0",
      description: config.description || "x402-protected Cloudflare Worker API",
    },
    servers: [{ url: origin }],
    paths,
  };
}

export function buildLlmsTxt(config, origin, { signingKeys = [] } = {}) {
  const routes = normalizeRoutes(config);
  const lines = [
    `# ${config.name || "x402-worker"}`,
    "",
    `> ${config.description || "x402-protected Cloudflare Worker API"}`,
    "",
    "## Discovery",
    `- x402 Manifest: ${origin}/.well-known/x402.json`,
    `- MCP Manifest: ${origin}/.well-known/mcp.json`,
    `- OpenAPI 3.1: ${origin}/openapi.json`,
    "",
    "## Paid Endpoints",
  ];
  for (const r of routes) {
    lines.push(`- ${r.method} ${origin}${r.path} — ${r.description} (${r.amount} atomic units on ${r.network})`);
  }
  lines.push(
    "",
    "## Payment & Safety Guarantees",
    "- Protocol: x402 v2 (send PAYMENT-SIGNATURE header; unpaid requests return HTTP 402 with PAYMENT-REQUIRED).",
    "- Post-fetch settlement: payment is settled only after the endpoint returns HTTP 2xx with non-empty valid JSON; upstream failures return HTTP 503 with $0 settled.",
    "- Fail-closed config: missing or invalid X402_PAY_TO returns HTTP 503 with $0 settled."
  );
  if (signingKeys.length > 0) {
    lines.push(`- Signed receipts: responses include X-X402-Receipt and X-X402-Receipt-Sig (Ed25519), verifiable against signingKeys in ${origin}/.well-known/x402.json.`);
  }
  return lines.join("\n") + "\n";
}

/**
 * Create a discovery router serving /.well-known/x402.json, /.well-known/mcp.json,
 * /openapi.json, and /llms.txt with CORS headers.
 */
export function createDiscoveryRouter(config = {}) {
  return async function handleDiscovery(request, { payTo, signingKeys = [] } = {}) {
    if (request.method !== "GET" && request.method !== "HEAD") return null;
    const url = new URL(request.url);
    const origin = url.origin;
    const cors = config.cors;

    if (url.pathname === "/.well-known/x402.json") {
      const body = JSON.stringify(buildWellKnownX402(config, origin, { payTo, signingKeys }), null, 2);
      return withCorsHeaders(
        new Response(request.method === "HEAD" ? null : body, {
          status: 200,
          headers: {
            "content-type": "application/json; charset=utf-8",
            "cache-control": "public, max-age=300",
          },
        }),
        cors
      );
    }

    if (url.pathname === "/.well-known/mcp.json") {
      const body = JSON.stringify(buildWellKnownMcp(config, origin), null, 2);
      return withCorsHeaders(
        new Response(request.method === "HEAD" ? null : body, {
          status: 200,
          headers: {
            "content-type": "application/json; charset=utf-8",
            "cache-control": "public, max-age=300",
          },
        }),
        cors
      );
    }

    if (url.pathname === "/openapi.json") {
      const body = JSON.stringify(buildOpenApiSpec(config, origin), null, 2);
      return withCorsHeaders(
        new Response(request.method === "HEAD" ? null : body, {
          status: 200,
          headers: {
            "content-type": "application/json; charset=utf-8",
            "cache-control": "public, max-age=300",
          },
        }),
        cors
      );
    }

    if (url.pathname === "/llms.txt") {
      const body = buildLlmsTxt(config, origin, { signingKeys });
      return withCorsHeaders(
        new Response(request.method === "HEAD" ? null : body, {
          status: 200,
          headers: {
            "content-type": "text/plain; charset=utf-8",
            "cache-control": "public, max-age=300",
          },
        }),
        cors
      );
    }

    return null;
  };
}
