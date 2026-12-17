# scraper-antibot-diagnose-mcp

[中文文档](./README.zh-CN.md)

Zero-dependency MCP server and CLI for diagnosing why web scrapers get blocked (`403`, `429`, `461`, TLS/JA3/HTTP2 fingerprint mismatch, login walls) and identifying the exact WAF/anti-bot vendor protecting a URL.

Runs **100% locally** with zero telemetry and never transmits API keys or scraped content to third parties.

## What It Detects

- **Anti-Bot & WAF Signatures**: Cloudflare Turnstile, Cloudflare JS/Bot Challenge (`__cf_bm`, `cf_clearance`, `1015`), DataDome (`t=fe` vs IP-ban `t=bv`), PerimeterX / HUMAN (`_px3`), Akamai Bot Manager (`_abck`, `sec-cpt`), AWS WAF (`x-amzn-waf-action`), Imperva / Incapsula (`visid_incap_*`), Kasada (`x-kpsdk-ct`), GeeTest, hCaptcha, Google reCAPTCHA v2/v3, NetEase Yidun, Tencent T-Sec, and Alibaba Cloud Captcha.
- **Rate-Limit & Retry Headers**: Parses `Retry-After`, `X-RateLimit-*`, `RateLimit-*`, and HTTP 429 burst conditions.
- **TLS & Client Fingerprint Risk**: Flags non-browser client signatures (`curl`, `python-urllib`, `axios`, `node-fetch`) and inspects TLS version, cipher, and ALPN negotiation (`h2` vs `http/1.1`).
- **Actionable Remediation**: Emits engineering fixes first; when blocked or rate-limited, optionally surfaces structured fallback options (CAPTCHA solver endpoints or structured platform APIs in USD).

## Install & MCP Setup

### Claude Code / Cursor / Claude Desktop (Node `npx`)

```json
{
  "mcpServers": {
    "scraper-antibot-diagnose": {
      "command": "npx",
      "args": ["-y", "scraper-antibot-diagnose-mcp"]
    }
  }
}
```

### Python (`uvx` / `pip`)

```bash
pip install scraper-antibot-diagnose-mcp
# or run without installing:
uvx scraper-antibot-diagnose-mcp
```

## CLI Usage

```bash
# Live URL probe
npx -y scraper-antibot-diagnose-mcp diagnose https://example.com --ua curl

# Offline response analysis (no network call)
npx -y scraper-antibot-diagnose-mcp analyze \
  --url https://shop.example.com/item \
  --status 429 \
  --headers '{"x-datadome":"protected","retry-after":"30"}'

# Monthly cost estimator (DIY proxy + solver vs structured API)
npx -y scraper-antibot-diagnose-mcp estimate --requests 10000 --captcha turnstile --url https://www.tiktok.com/@a/video/1
```

## MCP Tools

1. `diagnose_url`: Live probe of headers, status code, TLS/ALPN, redirects, and anti-bot challenge bodies.
2. `analyze_http_response`: Pure offline classifier for pasted status codes, headers, and HTML snippets.
3. `estimate_bypass_cost`: Monthly USD breakdown of solver + residential bandwidth vs direct structured API calls.

## License

MIT
