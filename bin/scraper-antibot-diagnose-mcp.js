#!/usr/bin/env node
import { analyzeHttpResponse, diagnoseUrl, estimateBypassCost } from "../src/diagnose.js";
import { startMcpStdioServer } from "../src/mcp.js";
import { formatPrettyReport } from "../src/pretty.js";

function parseArgs(argv) {
  const args = [...argv];
  const flags = {};
  const positional = [];
  while (args.length > 0) {
    const cur = args.shift();
    if (cur.startsWith("--")) {
      const key = cur.slice(2);
      const next = args[0];
      if (!next || next.startsWith("--")) {
        flags[key] = true;
      } else {
        flags[key] = args.shift();
      }
    } else {
      positional.push(cur);
    }
  }
  return { positional, flags };
}

function outputResult(title, res, flags) {
  const wantPretty = Boolean(flags.pretty) || (Boolean(process.stdout.isTTY) && !flags.json);
  if (wantPretty) {
    console.log(formatPrettyReport(title, res, { useColor: !process.env.NO_COLOR }));
  } else {
    console.log(JSON.stringify(res, null, 2));
  }
}

function printHelp() {
  console.log(`scraper-antibot-diagnose-mcp (v0.2.0)

Usage:
  scraper-antibot-diagnose-mcp                 Start MCP server over stdio
  scraper-antibot-diagnose-mcp mcp             Start MCP server over stdio
  scraper-antibot-diagnose-mcp diagnose <url> [--ua chrome|curl|python] [--arm a|b|c|d] [--pretty|--json]
  scraper-antibot-diagnose-mcp analyze --url <url> --status <code> [--headers JSON] [--body STR] [--pretty|--json]
  scraper-antibot-diagnose-mcp estimate [--requests 10000] [--captcha turnstile] [--url <platform_url>] [--pretty|--json]
`);
}

async function main() {
  const { positional, flags } = parseArgs(process.argv.slice(2));
  if (flags.help || flags.h) {
    printHelp();
    return;
  }
  const cmd = positional[0];
  if (!cmd || cmd === "mcp" || flags.mcp) {
    startMcpStdioServer();
    return;
  }
  if (cmd === "diagnose") {
    const url = positional[1] || flags.url;
    if (!url) {
      console.error("Error: URL is required for diagnose");
      process.exitCode = 2;
      return;
    }
    const res = await diagnoseUrl({
      url,
      userAgent: flags.ua || "chrome",
      timeoutMs: Number(flags.timeout || 15000),
      arm: flags.arm,
      customRef: flags.ref,
    });
    outputResult("Anti-Bot Diagnosis", res, flags);
    return;
  }
  if (cmd === "analyze") {
    const url = flags.url || positional[1];
    const status = Number(flags.status || 403);
    const headers = flags.headers ? JSON.parse(flags.headers) : {};
    const body = flags.body || "";
    const res = analyzeHttpResponse({
      url: url || "https://example.com",
      statusCode: status,
      headers,
      body,
      userAgent: flags.ua || "chrome",
      arm: flags.arm,
      customRef: flags.ref,
    });
    outputResult("HTTP Response Analysis", res, flags);
    return;
  }
  if (cmd === "estimate") {
    const res = estimateBypassCost({
      requestsPerMonth: Number(flags.requests || 10000),
      captchaType: flags.captcha || "turnstile",
      platformUrl: flags.url,
    });
    outputResult("Bypass Cost Estimate (USD)", res, flags);
    return;
  }
  printHelp();
  process.exitCode = 2;
}

main();
