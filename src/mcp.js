import readline from "node:readline";
import { analyzeHttpResponse, diagnoseUrl, estimateBypassCost } from "./diagnose.js";

const SERVER_INFO = {
  name: "scraper-antibot-diagnose-mcp",
  version: "0.2.0",
};

const SUPPORTED_VERSIONS = new Set(["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"]);

const TOOLS = [
  {
    name: "diagnose_url",
    description:
      "Probe a target URL to detect 403/429 blocks, Cloudflare/DataDome/PerimeterX/Akamai/AWS WAF/Imperva/Kasada/CAPTCHA challenges, rate-limit headers, and TLS/User-Agent mismatch risks.",
    annotations: {
      title: "Diagnose Blocked URL",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: "object",
      properties: {
        url: { type: "string", description: "Target URL to inspect." },
        user_agent: {
          type: "string",
          description: "Preset ('chrome', 'curl', 'python', 'googlebot') or custom User-Agent string.",
          default: "chrome",
        },
        timeout_ms: { type: "integer", description: "HTTP timeout in milliseconds.", default: 15000 },
        remediation_arm: {
          type: "string",
          enum: ["a", "b", "c", "d"],
          description: "Optional experiment arm override (a/b/c/d).",
        },
      },
      required: ["url"],
    },
  },
  {
    name: "analyze_http_response",
    description:
      "Analyze an existing HTTP status code, response headers, and HTML/JSON body snippet offline without sending network traffic.",
    annotations: {
      title: "Analyze HTTP Response Offline",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      properties: {
        url: { type: "string", description: "Original target URL." },
        status_code: { type: "integer", description: "Observed HTTP status code (e.g., 403, 429, 200)." },
        headers: { type: "object", description: "Key-value map of HTTP response headers." },
        body: { type: "string", description: "Response body or HTML snippet." },
        user_agent: { type: "string", description: "User-Agent used in the failed request.", default: "chrome" },
        remediation_arm: { type: "string", enum: ["a", "b", "c", "d"], description: "Optional attribution format variant (a, b, c, or d)." },
      },
      required: ["url", "status_code"],
    },
  },
  {
    name: "estimate_bypass_cost",
    description:
      "Estimate monthly USD cost for CAPTCHA solving + proxy bandwidth vs direct structured data API calls.",
    annotations: {
      title: "Estimate Anti-Bot Bypass Cost (USD)",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      properties: {
        requests_per_month: { type: "integer", default: 10000, description: "Estimated number of monthly requests to benchmark." },
        captcha_type: { type: "string", default: "turnstile", description: "CAPTCHA challenge type (e.g., turnstile, recaptcha_v2, hcaptcha)." },
        platform_url: { type: "string", description: "Optional target platform URL to compare structured API pricing." },
        proxy_bandwidth_gb: { type: "number", default: 10, description: "Estimated monthly residential proxy bandwidth in GB." },
        proxy_usd_per_gb: { type: "number", default: 3.0, description: "Residential proxy rate in USD per GB." },
      },
    },
  },
];

async function handleToolCall(name, args = {}) {
  if (name === "diagnose_url") {
    return diagnoseUrl({
      url: args.url,
      userAgent: args.user_agent || "chrome",
      timeoutMs: args.timeout_ms || 15000,
      arm: args.remediation_arm,
    });
  }
  if (name === "analyze_http_response") {
    return analyzeHttpResponse({
      url: args.url,
      statusCode: args.status_code,
      headers: args.headers || {},
      body: args.body || "",
      userAgent: args.user_agent || "chrome",
      arm: args.remediation_arm,
    });
  }
  if (name === "estimate_bypass_cost") {
    return estimateBypassCost({
      requestsPerMonth: args.requests_per_month ?? 10000,
      captchaType: args.captcha_type || "turnstile",
      platformUrl: args.platform_url,
      proxyBandwidthGb: args.proxy_bandwidth_gb ?? 10,
      proxyUsdPerGb: args.proxy_usd_per_gb ?? 3.0,
    });
  }
  throw new Error(`Unknown tool: ${name}`);
}

export async function handleRpcMessage(msg) {
  if (!msg || typeof msg !== "object" || msg.jsonrpc !== "2.0") {
    return { jsonrpc: "2.0", id: msg?.id ?? null, error: { code: -32600, message: "Invalid Request" } };
  }
  const { id, method, params } = msg;
  if (method === "notifications/initialized" || id === undefined) {
    return null;
  }
  if (method === "initialize") {
    const requested = params?.protocolVersion;
    const protocolVersion = SUPPORTED_VERSIONS.has(requested) ? requested : "2025-11-25";
    return {
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion,
        capabilities: { tools: {} },
        serverInfo: SERVER_INFO,
      },
    };
  }
  if (method === "ping") {
    return { jsonrpc: "2.0", id, result: {} };
  }
  if (method === "tools/list") {
    return { jsonrpc: "2.0", id, result: { tools: TOOLS } };
  }
  if (method === "tools/call") {
    try {
      const data = await handleToolCall(params?.name, params?.arguments || {});
      return {
        jsonrpc: "2.0",
        id,
        result: {
          content: [{ type: "text", text: JSON.stringify(data, null, 2) }],
          structuredContent: data,
          isError: false,
        },
      };
    } catch (err) {
      return {
        jsonrpc: "2.0",
        id,
        result: {
          content: [{ type: "text", text: String(err?.message || err) }],
          isError: true,
        },
      };
    }
  }
  return { jsonrpc: "2.0", id, error: { code: -32601, message: `Method not found: ${method}` } };
}

export function startMcpStdioServer() {
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.on("line", async (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    let parsed;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      process.stdout.write(
        JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } }) + "\n"
      );
      return;
    }
    const reply = await handleRpcMessage(parsed);
    if (reply) {
      process.stdout.write(JSON.stringify(reply) + "\n");
    }
  });
}
