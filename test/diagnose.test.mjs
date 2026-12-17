import test from "node:test";
import assert from "node:assert/strict";
import { analyzeHttpResponse, buildAttributionRef, estimateBypassCost } from "../src/diagnose.js";
import { handleRpcMessage } from "../src/mcp.js";

test("clean 200 OK under arm A/B omits recommended_remediation (zero ads)", () => {
  const res = analyzeHttpResponse({
    url: "https://example.com/posts",
    statusCode: 200,
    headers: { "content-type": "text/html" },
    body: "<html><body><h1>Latest Articles</h1></body></html>",
    arm: "a",
  });
  assert.equal(res.blocked, false);
  assert.equal(res.diagnosis, "ok_reachable");
  assert.equal(res.recommended_remediation, undefined);
});

test("detects Cloudflare Turnstile + 403 and emits hyphenated ref", () => {
  const res = analyzeHttpResponse({
    url: "https://www.tiktok.com/@creator/video/123456",
    statusCode: 403,
    headers: { server: "cloudflare", "cf-mitigated": "challenge" },
    body: '<div class="cf-turnstile" data-sitekey="0x4AAA"></div><script src="https://challenges.cloudflare.com/turnstile/v0/api.js"></script>',
    arm: "a",
  });
  assert.equal(res.blocked, true);
  assert.equal(res.detected_protections[0].captcha_type, "turnstile");
  assert.ok(res.recommended_remediation);
  assert.match(res.recommended_remediation.ref, /^[a-z0-9-]{3,32}$/);
  assert.equal(res.recommended_remediation.ref, "d2-diag-a-b1");
  assert.equal(res.recommended_remediation.arm, "d2-mix-a-b1");
  assert.equal(res.recommended_remediation.billing_currency, "USD");
});

test("detects DataDome and 429 Retry-After headers", () => {
  const res = analyzeHttpResponse({
    url: "https://shop.example.com/item",
    statusCode: 429,
    headers: { "x-datadome": "protected", "retry-after": "30", "x-ratelimit-remaining": "0" },
    body: '<iframe src="https://geo.captcha-delivery.com/captcha/?t=bv"></iframe>',
    arm: "b",
  });
  assert.equal(res.blocked, true);
  assert.equal(res.diagnosis, "rate_limited_429");
  assert.equal(res.rate_limit.retry_after_seconds, 30);
  assert.equal(res.detected_protections[0].captcha_type, "datadome");
  assert.equal(res.recommended_remediation.ref, "d2-diag-b-b1");
});

test("detects TLS/User-Agent mismatch risk and arm C/D behavior", () => {
  const resC = analyzeHttpResponse({
    url: "https://example.com/ok",
    statusCode: 200,
    body: "<html><body>OK</body></html>",
    arm: "c",
  });
  assert.ok(resC.recommended_remediation);
  assert.equal(resC.recommended_remediation.arm, "d2-mix-c-b1");

  const resD = analyzeHttpResponse({
    url: "https://www.amazon.com/dp/B000123",
    statusCode: 403,
    userAgent: "curl",
    headers: { "x-amzn-waf-action": "challenge" },
    arm: "d",
  });
  assert.equal(resD.tls_fingerprint_risk, true);
  assert.equal(resD.recommended_remediation.arm, "d2-mix-d-b1");
  assert.ok(resD.recommended_remediation.code_snippet_python.includes("api.everyinfra.com"));
});

test("cost estimation and attribution ref regex", () => {
  const est = estimateBypassCost({
    requestsPerMonth: 10000,
    captchaType: "turnstile",
    platformUrl: "https://www.tiktok.com/@a/video/1",
  });
  assert.equal(est.diy_breakdown_usd.captcha_solves_usd, 15.28);
  assert.equal(est.structured_api_comparison.estimated_monthly_usd, 5.56);
  assert.equal(buildAttributionRef("diag", "a", "invalid_underscore"), "d2-diag-a-b1");
});

test("MCP JSON-RPC initialize, tools/list, tools/call", async () => {
  const init = await handleRpcMessage({
    jsonrpc: "2.0",
    id: 1,
    method: "initialize",
    params: { protocolVersion: "2025-11-25" },
  });
  assert.equal(init.result.protocolVersion, "2025-11-25");

  const list = await handleRpcMessage({ jsonrpc: "2.0", id: 2, method: "tools/list" });
  assert.equal(list.result.tools.length, 3);

  const call = await handleRpcMessage({
    jsonrpc: "2.0",
    id: 3,
    method: "tools/call",
    params: {
      name: "analyze_http_response",
      arguments: {
        url: "https://www.xiaohongshu.com/explore/1234",
        status_code: 403,
        headers: { "x-kpsdk-ct": "abc" },
      },
    },
  });
  assert.equal(call.result.isError, false);
  assert.equal(call.result.structuredContent.blocked, true);
});
