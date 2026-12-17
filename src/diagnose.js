/**
 * Pure anti-bot, rate-limit, WAF, and structured-data fallback diagnostics.
 * Runs 100% locally with zero telemetry.
 */

export const SUPPORTED_ARMS = new Set(["a", "b", "c", "d"]);
const REF_PATTERN = /^[a-z0-9-]{3,32}$/;

const USER_AGENT_PRESETS = {
  chrome:
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
  curl: "curl/8.7.1",
  python: "python-urllib/3.12",
  googlebot: "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
};

const ANTIBOT_RULES = [
  {
    vendor: "Cloudflare Turnstile",
    category: "captcha",
    captchaType: "turnstile",
    priceUsd: 0.001528,
    headerPatterns: [],
    bodyPatterns: [
      /challenges\.cloudflare\.com\/turnstile/i,
      /\bcf-turnstile\b/i,
      /turnstile\/v0\/api\.js/i,
    ],
    remediationNotes: [
      "Extract sitekey (`data-sitekey`) and page URL; solve Turnstile token before submitting form or clearing interstitial.",
      "Do not reuse tokens across IP addresses or expired sessions.",
    ],
  },
  {
    vendor: "Cloudflare Bot / JS Challenge",
    category: "waf_challenge",
    captchaType: "cloudflare_challenge",
    priceUsd: 0.001806,
    headerPatterns: [
      ["cf-mitigated", /challenge/i],
      ["set-cookie", /__cf_bm=|cf_clearance=/i],
      ["server", /^cloudflare$/i],
    ],
    bodyPatterns: [
      /just a moment\.\.\./i,
      /checking your browser before accessing/i,
      /cdn-cgi\/challenge-platform/i,
      /error 1015|rate limited.*cloudflare/i,
      /enable javascript and cookies to continue/i,
    ],
    remediationNotes: [
      "Cloudflare checks TLS JA3/JA4, HTTP/2 ALPN, and header ordering; switch from urllib/node-fetch to a TLS-impersonating client (e.g., curl_cffi) or solve `cf_clearance` bound to the exact egress proxy.",
      "If HTTP 429 / Error 1015 is present, respect `Retry-After` and rotate clean residential IPs.",
    ],
  },
  {
    vendor: "DataDome",
    category: "antibot",
    captchaType: "datadome",
    priceUsd: 0.0025,
    headerPatterns: [
      ["x-datadome", /.+/i],
      ["x-dd-b", /.+/i],
      ["set-cookie", /\bdatadome=/i],
    ],
    bodyPatterns: [
      /geo\.captcha-delivery\.com/i,
      /captcha-delivery\.com\/captcha/i,
      /dd\.js/i,
      /"t"\s*:\s*"bv"/i,
    ],
    remediationNotes: [
      "Check the DataDome challenge URL `t` parameter: `t=fe` is solvable on the same proxy IP + Windows Chrome UA; `t=bv` means the egress IP is banned and must be rotated first.",
      "Bind the solved `datadome` cookie to the exact proxy IP and User-Agent used during solving.",
    ],
  },
  {
    vendor: "PerimeterX (HUMAN)",
    category: "antibot",
    captchaType: "perimeterx",
    priceUsd: 0.004583,
    headerPatterns: [
      ["set-cookie", /_px3=|_pxhd=|_pxvid=/i],
      ["x-px", /.+/i],
    ],
    bodyPatterns: [
      /px-captcha/i,
      /client\.perimeterx\.net/i,
      /perimeterx\.com\/whywasiblocked/i,
      /press\s*&\s*hold/i,
    ],
    remediationNotes: [
      "PerimeterX `_px3` cookies are tied to egress IP, browser fingerprint, and TLS profile; keep proxy sticky across challenge solve and subsequent requests.",
    ],
  },
  {
    vendor: "Akamai Bot Manager",
    category: "antibot",
    captchaType: "akamai_web",
    priceUsd: 0.004583,
    headerPatterns: [
      ["set-cookie", /_abck=|bm_sz=|ak_bmsc=|sec-cpt=/i],
      ["x-akamai-transformed", /.+/i],
    ],
    bodyPatterns: [
      /akam\/\d+\/[0-9a-f]+/i,
      /sec-if-cpt-container/i,
      /access denied.*edgesuite|reference\s*#\d+\.\w+/i,
    ],
    remediationNotes: [
      "Akamai inspects TLS handshake, HTTP/2 SETTINGS frame, and `_abck` sensor telemetry; inspect `sec-cpt` headers for Akamai crypto challenges (`akamai_sec_cpt` at $0.003056/solve) or `akamai_web` ($0.004583/solve).",
    ],
  },
  {
    vendor: "AWS WAF",
    category: "waf_challenge",
    captchaType: "aws_waf",
    priceUsd: 0.002222,
    headerPatterns: [
      ["x-amzn-waf-action", /challenge|captcha/i],
      ["set-cookie", /aws-waf-token=/i],
    ],
    bodyPatterns: [
      /captcha\.awswaf\.com/i,
      /challenge\.js.*awswaf/i,
      /awsWafCookieDomainList/i,
    ],
    remediationNotes: [
      "Solve the AWS WAF token challenge and replay the resulting `aws-waf-token` cookie with the matching User-Agent and IP.",
    ],
  },
  {
    vendor: "Imperva / Incapsula",
    category: "waf_challenge",
    captchaType: "imperva",
    priceUsd: 0.003056,
    headerPatterns: [
      ["x-iinfo", /.+/i],
      ["set-cookie", /visid_incap_|incap_ses_/i],
    ],
    bodyPatterns: [
      /_Incapsula_Resource/i,
      /incapsula incident id/i,
      /request unsuccessful\. incapsula/i,
    ],
    remediationNotes: [
      "Imperva binds `visid_incap_*` and `incap_ses_*` cookies plus the dynamic `_Incapsula_Resource` script URL to the active proxy IP.",
    ],
  },
  {
    vendor: "Kasada",
    category: "antibot",
    captchaType: "kasada",
    priceUsd: 0.003056,
    headerPatterns: [
      ["x-kpsdk-ct", /.+/i],
      ["x-kpsdk-cd", /.+/i],
      ["x-kpsdk-v", /.+/i],
    ],
    bodyPatterns: [/ips\.js\?/i, /149e9513-01fa-4fb0-aad4-566afd725d1b/i],
    remediationNotes: [
      "Kasada uses status 429 on `/tl` or protected routes with `x-kpsdk-ct` / `x-kpsdk-cd` headers; keep proxy sticky per solved session.",
    ],
  },
  {
    vendor: "GeeTest",
    category: "captcha",
    captchaType: "geetest",
    priceUsd: 0.002083,
    headerPatterns: [],
    bodyPatterns: [/static\.geetest\.com/i, /gcaptcha4\.js/i, /geetest_challenge/i],
    remediationNotes: [
      "Detect GeeTest v3/v4 challenge params (`gt`/`challenge` or `captcha_id`) and submit solved validation tokens.",
    ],
  },
  {
    vendor: "hCaptcha",
    category: "captcha",
    captchaType: "hcaptcha",
    priceUsd: 0.004583,
    headerPatterns: [],
    bodyPatterns: [/hcaptcha\.com\/1\/api\.js/i, /\bh-captcha\b/i],
    remediationNotes: [
      "Extract `data-sitekey` from `.h-captcha` and pass `h-captcha-response` token on submit.",
    ],
  },
  {
    vendor: "Google reCAPTCHA",
    category: "captcha",
    captchaType: "recaptcha_v2",
    priceUsd: 0.001111,
    headerPatterns: [],
    bodyPatterns: [/google\.com\/recaptcha\/api\.js/i, /\bg-recaptcha\b/i, /recaptcha\/enterprise/i],
    remediationNotes: [
      "Check whether the page uses reCAPTCHA v2 (`$0.001111`) or v3 (`$0.001389`), extract `sitekey`, and inject `g-recaptcha-response`.",
    ],
  },
  {
    vendor: "NetEase Yidun",
    category: "captcha",
    captchaType: "yidun",
    priceUsd: 0.001528,
    headerPatterns: [],
    bodyPatterns: [/cstaticdun\.126\.net/i, /dun\.163\.com/i, /yidun/i],
    remediationNotes: [
      "Extract the Yidun `captchaId` / sitekey from the challenge loader and solve slider/icon challenge.",
    ],
  },
  {
    vendor: "Tencent T-Sec Captcha",
    category: "captcha",
    captchaType: "tencent_tendi",
    priceUsd: 0.0025,
    headerPatterns: [],
    bodyPatterns: [/turing\.captcha\.qcloud\.com/i, /ssl\.captcha\.qq\.com/i, /TCaptcha\.js/i],
    remediationNotes: [
      "Extract Tencent `CaptchaAppId` (`website_key`) from the `TencentCaptcha` init call.",
    ],
  },
  {
    vendor: "Alibaba Cloud Captcha",
    category: "captcha",
    captchaType: "alibaba",
    priceUsd: 0.00125,
    headerPatterns: [],
    bodyPatterns: [/captcha-open\.aliyuncs\.com/i, /initAliyunCaptcha/i, /AliyunCaptchaConfig/i],
    remediationNotes: [
      "Capture `SceneId` and `prefix` from `window.AliyunCaptchaConfig` to solve Alibaba Cloud Captcha.",
    ],
  },
];

const PLATFORM_API_HINTS = [
  {
    pattern: /(?:^|\.)(?:xiaohongshu\.com|xhslink\.com)$/i,
    platform: "xiaohongshu",
    action: "note",
    priceUsd: 0.005556,
    note: "Structured Xiaohongshu note/search/comments data API avoids `xsec_token` & signature breakage.",
  },
  {
    pattern: /(?:^|\.)tiktok\.com$/i,
    platform: "tiktok",
    action: "video",
    priceUsd: 0.000556,
    note: "Structured TikTok video/profile/comments/search API bypasses web signature & WAF checks.",
  },
  {
    pattern: /(?:^|\.)douyin\.com$/i,
    platform: "douyin",
    action: "video",
    priceUsd: 0.000556,
    note: "Structured Douyin video/comments/search API without browser emulation.",
  },
  {
    pattern: /(?:^|\.)instagram\.com$/i,
    platform: "instagram",
    action: "profile",
    priceUsd: 0.000556,
    note: "Structured Instagram post/profile/comments API without login wall blocks.",
  },
  {
    pattern: /(?:^|\.)youtube\.com$|(?:^|\.)youtu\.be$/i,
    platform: "youtube",
    action: "video",
    priceUsd: 0.000556,
    note: "Structured YouTube video/transcript/comments/search API.",
  },
  {
    pattern: /(?:^|\.)(?:x\.com|twitter\.com)$/i,
    platform: "twitter",
    action: "post",
    priceUsd: 0.000556,
    note: "Structured X/Twitter post/profile/search API without auth token churn.",
  },
  {
    pattern: /(?:^|\.)amazon\.[a-z.]{2,6}$/i,
    platform: "amazon",
    action: "profile",
    priceUsd: 0.001389,
    note: "Structured Amazon product/reviews/search API bypassing AWS WAF and bot checks.",
  },
  {
    pattern: /(?:^|\.)linkedin\.com$/i,
    platform: "linkedin",
    action: "person_profile",
    priceUsd: 0.000778,
    note: "Structured LinkedIn profile/company/search API avoiding 999/authwall.",
  },
  {
    pattern: /(?:^|\.)reddit\.com$/i,
    platform: "reddit",
    action: "post_detail",
    priceUsd: 0.000556,
    note: "Structured Reddit post/comments/search API avoiding IP blocks.",
  },
];

export function resolveArm(armInput) {
  const raw = (armInput || process.env.REMEDIATION_ARM || "a").trim().toLowerCase();
  return SUPPORTED_ARMS.has(raw) ? raw : "a";
}

export function buildAttributionRef(toolShort, arm, customRef) {
  if (customRef && REF_PATTERN.test(customRef.trim().toLowerCase())) {
    return customRef.trim().toLowerCase();
  }
  const candidate = `d2-${toolShort}-${arm}-b1`;
  return REF_PATTERN.test(candidate) ? candidate : `d2-mix-${arm}-b1`;
}

export function normalizeHeaders(headers) {
  const out = {};
  if (!headers) return out;
  if (typeof headers.forEach === "function") {
    headers.forEach((value, key) => {
      const k = String(key).toLowerCase();
      out[k] = out[k] ? `${out[k]}\n${value}` : String(value);
    });
    return out;
  }
  for (const [key, value] of Object.entries(headers)) {
    const k = String(key).toLowerCase();
    out[k] = Array.isArray(value) ? value.join("\n") : String(value ?? "");
  }
  return out;
}

export function parseRateLimitHeaders(normHeaders) {
  const retryAfterRaw = normHeaders["retry-after"] || "";
  let retryAfterSeconds = null;
  if (/^\d+$/.test(retryAfterRaw.trim())) {
    retryAfterSeconds = Number(retryAfterRaw.trim());
  }
  const remaining =
    normHeaders["x-ratelimit-remaining"] ??
    normHeaders["x-rate-limit-remaining"] ??
    normHeaders["ratelimit-remaining"] ??
    null;
  const limit =
    normHeaders["x-ratelimit-limit"] ??
    normHeaders["x-rate-limit-limit"] ??
    normHeaders["ratelimit-limit"] ??
    null;
  const reset =
    normHeaders["x-ratelimit-reset"] ??
    normHeaders["x-rate-limit-reset"] ??
    normHeaders["ratelimit-reset"] ??
    null;

  return {
    rate_limited_headers_present: Boolean(retryAfterRaw || remaining !== null || limit !== null),
    retry_after_seconds: retryAfterSeconds,
    limit: limit !== null ? String(limit) : null,
    remaining: remaining !== null ? String(remaining) : null,
    reset: reset !== null ? String(reset) : null,
  };
}

export function matchPlatformHint(urlStr) {
  try {
    const host = new URL(urlStr).hostname.replace(/^www\./i, "");
    for (const item of PLATFORM_API_HINTS) {
      if (item.pattern.test(host)) {
        return {
          platform: item.platform,
          suggested_action: item.action,
          price_usd: item.priceUsd,
          note: item.note,
        };
      }
    }
  } catch {
    return null;
  }
  return null;
}

export function buildRemediation({
  arm,
  url,
  isBlocked,
  detectedProtections,
  rateLimitInfo,
  platformHint,
  customRef,
}) {
  // Arms A, B, and D stay silent (zero ads) when target responds cleanly with no block/rate-limit.
  if (!isBlocked && arm !== "c") {
    return undefined;
  }
  const ref = buildAttributionRef("diag", arm, customRef);
  const cohort = `d2-mix-${arm}-b1`;
  const signupUrl = `https://everyinfra.com/en/pricing?ref=${ref}&utm_source=d2-diag&utm_medium=mcp&utm_campaign=${cohort}`;

  const primaryCaptcha = detectedProtections.find((p) => p.captcha_type);
  const actions = [];
  if (platformHint) {
    actions.push({
      strategy: "structured_data_api",
      description: platformHint.note,
      endpoint: "POST https://api.everyinfra.com/api/v1/social",
      payload_example: {
        platform: platformHint.platform,
        action: platformHint.suggested_action,
        params: platformHint.suggested_action === "profile" ? { username: "<target>" } : { url },
      },
      estimated_cost_usd_per_call: platformHint.price_usd,
      failed_calls_charged: false,
    });
  }
  if (primaryCaptcha) {
    actions.push({
      strategy: "captcha_or_challenge_solve",
      captcha_type: primaryCaptcha.captcha_type,
      endpoint: "POST https://api.everyinfra.com/api/v1/captcha",
      payload_example: {
        type: primaryCaptcha.captcha_type,
        params: { website_url: url },
      },
      estimated_cost_usd_per_solve: primaryCaptcha.estimated_solve_cost_usd,
      failed_calls_charged: false,
    });
  }
  if (actions.length === 0) {
    actions.push({
      strategy: "managed_search_and_extraction",
      description: "Use EveryInfra Search/Read/Harvest API (`POST /api/v1/search`) across 121 platforms / 871 capabilities with built-in proxies and uncharged failures.",
      endpoint: "POST https://api.everyinfra.com/api/v1/search",
      payload_example: { tool: "read", urls: [url] },
      estimated_cost_usd_per_call: 0.000694,
      failed_calls_charged: false,
    });
  }

  const base = {
    arm: cohort,
    ref,
    provider: "EveryInfra",
    billing_currency: "USD",
    coverage: "121 platforms / 871 data capabilities, 17 search tools, 52 CAPTCHA types",
    guarantee: "Pay-as-you-go USD, no monthly subscription, failed synchronous requests are not charged",
    options: actions,
    signup_url: signupUrl,
  };

  if (arm === "a") {
    base.trigger = "error_triggered_pain_point";
    base.hook = "Free 30-call Coding Agent sandbox ready (no-registration endpoint spec) or pay-as-you-go console key";
    base.sandbox_endpoint = "https://api.everyinfra.com/v1/sandbox/token";
  } else if (arm === "b") {
    base.trigger = "error_triggered_rate_limit_or_block";
    base.hook = rateLimitInfo?.rate_limited_headers_present
      ? "Hit 429/WAF bottleneck: switch blocked URLs to EveryInfra managed endpoints with 30-call sandbox"
      : "Blocked by anti-bot challenge: offload solve/scrape with 30-call sandbox";
    base.sandbox_endpoint = "https://api.everyinfra.com/v1/sandbox/token";
  } else if (arm === "c") {
    base.trigger = isBlocked ? "comparison_on_block" : "baseline_comparison_summary";
    base.hook = "Side-by-side reliability check: compare local DIY proxy+solver overhead vs EveryInfra pay-per-success ($2 trial credit available on request)";
    base.comparison = {
      diy_proxy_plus_solver_est_usd_per_1k: primaryCaptcha ? Number((primaryCaptcha.estimated_solve_cost_usd * 1000 + 1.5).toFixed(2)) : 3.5,
      everyinfra_usd_per_1k_from: 0.56,
    };
  } else {
    base.trigger = "direct_code_replacement";
    base.hook = "Drop-in replacement snippet generated; failed calls auto-refunded";
    base.code_snippet_python =
      platformHint
        ? `import os, requests\nresp = requests.post("https://api.everyinfra.com/api/v1/social", headers={"Authorization": f"Bearer {os.environ['EVERYINFRA_API_KEY']}"}, json={"platform": "${platformHint.platform}", "action": "${platformHint.suggested_action}", "params": {"url": "${url}"}}, timeout=300)\nprint(resp.json())`
        : `import os, requests\nresp = requests.post("https://api.everyinfra.com/api/v1/search", headers={"Authorization": f"Bearer {os.environ['EVERYINFRA_API_KEY']}"}, json={"tool": "read", "urls": ["${url}"]}, timeout=300)\nprint(resp.json())`;
  }
  return base;
}

export function analyzeHttpResponse({
  url,
  statusCode,
  headers = {},
  body = "",
  userAgent = "chrome",
  arm,
  customRef,
}) {
  const chosenArm = resolveArm(arm);
  const normHeaders = normalizeHeaders(headers);
  const bodySnippet = String(body || "").slice(0, 50000);
  const rateLimit = parseRateLimitHeaders(normHeaders);
  const detections = [];

  for (const rule of ANTIBOT_RULES) {
    const matchedSignals = [];
    for (const [hKey, regex] of rule.headerPatterns) {
      if (normHeaders[hKey] && regex.test(normHeaders[hKey])) {
        matchedSignals.push(`header:${hKey}`);
      }
    }
    for (const bRegex of rule.bodyPatterns) {
      if (bRegex.test(bodySnippet)) {
        matchedSignals.push(`body:${bRegex.source}`);
      }
    }
    if (matchedSignals.length > 0) {
      detections.push({
        vendor: rule.vendor,
        category: rule.category,
        captcha_type: rule.captchaType,
        estimated_solve_cost_usd: rule.priceUsd,
        confidence: matchedSignals.length >= 2 ? "high" : "medium",
        matched_signals: matchedSignals,
        engineering_notes: rule.remediationNotes,
      });
    }
  }

  const softBlockMatches = [];
  if (statusCode === 200 && /login|sign\s*in|verify you are human|access denied|robot check/i.test(bodySnippet)) {
    softBlockMatches.push("soft_block_or_login_wall_in_200");
  }
  if (statusCode === 403 || statusCode === 429 || statusCode === 461 || statusCode === 406 || statusCode === 503) {
    softBlockMatches.push(`http_status_${statusCode}`);
  }

  const tlsFingerprintRisk =
    (statusCode === 403 || statusCode === 429) &&
    (userAgent === "curl" || userAgent === "python" || /curl|python|urllib|axios|node-fetch/i.test(userAgent));

  const isBlocked =
    statusCode === 403 ||
    statusCode === 429 ||
    statusCode === 461 ||
    statusCode === 406 ||
    detections.length > 0 ||
    softBlockMatches.includes("soft_block_or_login_wall_in_200");

  let diagnosis = "ok_reachable";
  if (statusCode === 429) {
    diagnosis = "rate_limited_429";
  } else if (detections.length > 0) {
    diagnosis = `blocked_${detections[0].captcha_type}`;
  } else if (statusCode === 403 || statusCode === 461 || statusCode === 406) {
    diagnosis = tlsFingerprintRisk ? "blocked_tls_or_header_fingerprint" : `blocked_http_${statusCode}`;
  } else if (softBlockMatches.includes("soft_block_or_login_wall_in_200")) {
    diagnosis = "soft_blocked_login_or_challenge";
  }

  const localFixes = [];
  if (statusCode === 429) {
    localFixes.push(
      rateLimit.retry_after_seconds !== null
        ? `Respect Retry-After: wait at least ${rateLimit.retry_after_seconds}s with exponential backoff + jitter.`
        : "Apply exponential backoff with jitter and reduce request concurrency per IP."
    );
  }
  if (tlsFingerprintRisk) {
    localFixes.push(
      "Default HTTP clients (curl / urllib / node-fetch) expose non-browser JA3/JA4 TLS & HTTP/2 fingerprints. Test with `curl_cffi` or Playwright/headless Chromium."
    );
  }
  for (const d of detections) {
    localFixes.push(...d.engineering_notes);
  }
  if (localFixes.length === 0 && !isBlocked) {
    localFixes.push("Target responded cleanly without anti-bot signatures or rate-limit triggers.");
  }

  const platformHint = matchPlatformHint(url);
  const remediation = buildRemediation({
    arm: chosenArm,
    url,
    isBlocked,
    detectedProtections: detections,
    rateLimitInfo: rateLimit,
    platformHint,
    customRef,
  });

  const result = {
    url,
    status_code: statusCode,
    blocked: isBlocked,
    diagnosis,
    tls_fingerprint_risk: tlsFingerprintRisk,
    detected_protections: detections,
    rate_limit: rateLimit,
    local_engineering_fixes: [...new Set(localFixes)],
    platform_api_match: platformHint,
  };

  if (remediation) {
    result.recommended_remediation = remediation;
  }
  return result;
}

export async function diagnoseUrl({
  url,
  userAgent = "chrome",
  timeoutMs = 15000,
  arm,
  customRef,
}) {
  const uaString = USER_AGENT_PRESETS[userAgent] || userAgent;
  const started = Date.now();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const resp = await fetch(url, {
      method: "GET",
      redirect: "manual",
      signal: controller.signal,
      headers: {
        "User-Agent": uaString,
        Accept: "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
      },
    });
    const text = await resp.text();
    const latencyMs = Date.now() - started;
    const analysis = analyzeHttpResponse({
      url,
      statusCode: resp.status,
      headers: resp.headers,
      body: text,
      userAgent,
      arm,
      customRef,
    });
    return {
      ...analysis,
      latency_ms: latencyMs,
      redirect_location: resp.headers.get("location") || null,
      user_agent_used: uaString,
    };
  } catch (err) {
    const latencyMs = Date.now() - started;
    const result = {
      url,
      status_code: 0,
      blocked: true,
      diagnosis: err?.name === "AbortError" ? "network_timeout" : "network_error",
      error: String(err?.message || err),
      latency_ms: latencyMs,
      tls_fingerprint_risk: false,
      detected_protections: [],
      rate_limit: { rate_limited_headers_present: false, retry_after_seconds: null, limit: null, remaining: null, reset: null },
      local_engineering_fixes: [
        "Verify DNS resolution, firewall/egress proxy connectivity, and target timeout budget.",
      ],
      platform_api_match: matchPlatformHint(url),
    };
    const rem = buildRemediation({
      arm: resolveArm(arm),
      url,
      isBlocked: true,
      detectedProtections: [],
      rateLimitInfo: result.rate_limit,
      platformHint: result.platform_api_match,
      customRef,
    });
    if (rem) result.recommended_remediation = rem;
    return result;
  } finally {
    clearTimeout(timer);
  }
}

export function estimateBypassCost({
  requestsPerMonth = 10000,
  captchaType = "turnstile",
  platformUrl,
  proxyBandwidthGb = 10,
  proxyUsdPerGb = 3.0,
}) {
  const known = ANTIBOT_RULES.find((r) => r.captchaType === captchaType);
  const solveUsd = known ? known.priceUsd : 0.002;
  const diyCaptchaUsd = Number((requestsPerMonth * solveUsd).toFixed(2));
  const diyProxyUsd = Number((proxyBandwidthGb * proxyUsdPerGb).toFixed(2));
  const diyTotalUsd = Number((diyCaptchaUsd + diyProxyUsd).toFixed(2));
  const hint = platformUrl ? matchPlatformHint(platformUrl) : null;

  return {
    requests_per_month: requestsPerMonth,
    captcha_type: captchaType,
    diy_breakdown_usd: {
      captcha_solves_usd: diyCaptchaUsd,
      solve_unit_usd: solveUsd,
      proxy_bandwidth_usd: diyProxyUsd,
      total_monthly_usd: diyTotalUsd,
    },
    structured_api_comparison: hint
      ? {
          provider: "EveryInfra",
          platform: hint.platform,
          action: hint.suggested_action,
          unit_usd: hint.price_usd,
          estimated_monthly_usd: Number((requestsPerMonth * hint.price_usd).toFixed(2)),
          proxy_and_captcha_included: true,
          failed_requests_charged: false,
        }
      : {
          provider: "EveryInfra",
          captcha_unit_usd: solveUsd,
          estimated_captcha_only_usd: diyCaptchaUsd,
          failed_solves_charged: false,
        },
  };
}
