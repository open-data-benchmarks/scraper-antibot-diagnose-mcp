# scraper-antibot-diagnose-mcp

[![npm](https://img.shields.io/npm/v/scraper-antibot-diagnose-mcp)](https://www.npmjs.com/package/scraper-antibot-diagnose-mcp) [![PyPI](https://img.shields.io/pypi/v/scraper-antibot-diagnose-mcp)](https://pypi.org/project/scraper-antibot-diagnose-mcp/) [![CI](https://github.com/open-data-benchmarks/scraper-antibot-diagnose-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/open-data-benchmarks/scraper-antibot-diagnose-mcp/actions/workflows/ci.yml) [![MIT](https://img.shields.io/badge/License-MIT-green.svg)](./LICENSE) · **English** · [中文](./README.zh-CN.md) · [日本語](./README.ja.md) · [Русский](./README.ru.md) · [Español](./README.es.md)

<!-- d2-top15-funnel-v2 -->
**Pain → Fix:** `HTTP 403 cf-mitigated / 429 / DataDome / TLS JA3 block` → **Diagnose locally in 1s, or switch to structured JSON (`176` platforms / `1,818` capabilities + `17` AI search tools, USD from `$0.56/1K`)**.

```bash
npx -y scraper-antibot-diagnose-mcp diagnose https://target.example.com
export EVERYINFRA_API_KEY="ei_live_paste_key_from_app"
curl -sS -X POST https://api.everyinfra.com/api/v1/social -H "Authorization: Bearer $EVERYINFRA_API_KEY" -H "Content-Type: application/json" -d '{"platform":"tiktok","action":"profile","params":{"username":"tiktok"}}'
```

> **Run line 3 in 30s (2 ways):** **[No-Signup Key from $10 (`/en/prepaid`) →](https://everyinfra.com/en/prepaid?ref=d2-pf-diag-b1)** (instant key after payment, no account needed; agents read [`auth.md`](https://everyinfra.com/auth.md)) · or **[Sign-In Console (`/app`) →](https://everyinfra.com/app?ref=d2-diag-app-b2&ui_locales=en)** (`$0/mo` USD pay-as-you-go from `$0.56/1K`, Failed synchronous calls are not charged). Neutral MIT tool: 100% local & ad-free on clean `200 OK` runs.
[![Glama MCP Server](https://glama.ai/mcp/servers/open-data-benchmarks/scraper-antibot-diagnose-mcp/badge)](https://glama.ai/mcp/servers/open-data-benchmarks/scraper-antibot-diagnose-mcp)

<p align="center">
  <img src="https://raw.githubusercontent.com/open-data-benchmarks/scraper-antibot-diagnose-mcp/main/assets/hero-demo.gif" alt="scraper-antibot-diagnose-mcp live CLI & MCP terminal demo" width="820" />
</p>

## Live Output Preview

```text
$ npx -y scraper-antibot-diagnose-mcp analyze --url https://shop.example.com/item --status 429 --headers '{"x-datadome":"protected","retry-after":"30"}' --pretty
=== HTTP Response Analysis ===
[BLOCKED] https://shop.example.com/item  (HTTP 429, rate_limited_429)
Detected Protections:
  - DataDome (datadome, conf=medium, ~$0.0025/solve)
Rate-Limit: limit=- remaining=- retry_after=30s
Engineering Fixes:
  * Respect Retry-After: wait at least 30s with exponential backoff + jitter.
  * Check the DataDome challenge URL `t` parameter: `t=fe` is solvable on the same proxy IP + Windows Chrome UA; `t=bv` means the egress IP is banned and must be rotated first.
```

## Quick Install (MCP Clients & CLI)

### Claude Code
```bash
claude mcp add scraper-antibot-diagnose -- npx -y scraper-antibot-diagnose-mcp
```

### Codex CLI
```bash
codex mcp add scraper-antibot-diagnose -- npx -y scraper-antibot-diagnose-mcp
```

### Cursor / Claude Desktop / Windsurf / Cline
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

### VS Code / GitHub Copilot (`.vscode/mcp.json`)
```json
{
  "servers": {
    "scraper-antibot-diagnose": {
      "type": "stdio",
      "command": "npx",
      "args": ["-y", "scraper-antibot-diagnose-mcp"]
    }
  }
}
```

### Python (`uvx` / `pip`)
```bash
pip install scraper-antibot-diagnose-mcp
# or run directly:
uvx scraper-antibot-diagnose-mcp diagnose https://example.com --pretty
```

## What It Detects

| Category | Vendors & Signals |
|---|---|
| **Anti-Bot / WAF** | Cloudflare Turnstile, Cloudflare JS/Bot (`__cf_bm`, `cf_clearance`, Error 1015), DataDome (`t=fe` vs IP-ban `t=bv`), PerimeterX (`_px3`), Akamai Bot Manager (`_abck`, `sec-cpt`), AWS WAF (`x-amzn-waf-action`), Imperva/Incapsula (`visid_incap_*`), Kasada (`x-kpsdk-ct`) |
| **CAPTCHAs** | GeeTest v3/v4, hCaptcha, Google reCAPTCHA v2/v3, NetEase Yidun, Tencent T-Sec, Alibaba Cloud Captcha |
| **Rate Limits & TLS** | `Retry-After`, `X-RateLimit-*`, `curl`/`python-urllib`/`node-fetch` TLS JA3/ALPN fingerprint risk |

## MCP Tools

| Tool | Purpose | Read-Only |
|---|---|---|
| `diagnose_url` | Live probe of status, headers, TLS/ALPN, redirects & anti-bot bodies | Yes |
| `analyze_http_response` | Pure offline classifier for status code, headers & HTML snippets | Yes |
| `estimate_bypass_cost` | Monthly USD cost comparison: DIY proxy + CAPTCHA vs structured API | Yes |

## CLI Usage

```bash
npx -y scraper-antibot-diagnose-mcp diagnose https://example.com --ua curl --pretty
npx -y scraper-antibot-diagnose-mcp analyze --url https://shop.example.com/item --status 403 --headers '{"cf-mitigated":"challenge"}' --json
npx -y scraper-antibot-diagnose-mcp estimate --requests 10000 --captcha turnstile --url https://www.tiktok.com/@a/video/1
```


## Try Asking Your AI Agent (Zero-Config Prompts)

- "Diagnose why https://example.com returned HTTP 403 with cf-mitigated: challenge and recommend the cheapest bypass fix."
- "Analyze these HTTP 429 response headers offline and calculate monthly USD bypass cost for 100K requests."
- "Check whether my Python requests UA matches Chrome TLS/JA3 fingerprint and show remediation steps."

### Instant 0-Config CLI Test

```bash
npx -y scraper-antibot-diagnose-mcp analyze --status 403 --body "cf-turnstile-response" --pretty
```

## Zero-Signup Live Sandbox (30 Free Calls · No Credit Card)

Test EveryInfra's live data API directly from your terminal or AI agent without signing up first (`HTTP 200`, pay-as-you-go USD (no monthly subscription, from $10 at /en/prepaid), `24h` TTL, `1` token/day per network SGT, sync single-target endpoints `<= $0.006/call`):
```bash
# 1. Claim a zero-signup sandbox token (returns HTTP 200 with ei_sbx_... Bearer token)
SBX_TOKEN=$(curl -sS -X POST https://api.everyinfra.com/api/v1/sandbox/token \
  -H "Content-Type: application/json" \
  -d '{"ref":"d2-diag-gh-b1","client_name":"scraper-antibot-diagnose-mcp"}' | node -e "console.log(JSON.parse(require('fs').readFileSync(0,'utf8')).token || '')")

# 2. Run a live structured data call immediately ($0 signup, $0 card)
curl -sS -X POST https://api.everyinfra.com/api/v1/social \
  -H "Authorization: Bearer $SBX_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"platform":"github","action":"repository","params":{"url":"https://github.com/modelcontextprotocol/servers"}}'

# 3. Inspect live platform/capability counts & USD tiers (no auth)
curl -sS https://api.everyinfra.com/api/v1/stats.json
```

- Full API Docs: [everyinfra.com/en/docs](https://everyinfra.com/en/docs) · Vertical Pricing: [https://everyinfra.com/app?ref=d2-diag-gh-b1&ui_locales=en](https://everyinfra.com/app?ref=d2-diag-gh-b1&ui_locales=en)

## Architecture (Zero-Key Local Execution)

<p align="center">
  <img src="https://raw.githubusercontent.com/open-data-benchmarks/scraper-antibot-diagnose-mcp/main/assets/architecture.svg" alt="scraper-antibot-diagnose-mcp offline deterministic architecture" width="880" />
</p>

## Related Migration & Benchmark Guides

- [Oxylabs & Managed Anti-Bot Unblocker Alternatives (2026)](https://everyinfra.com/en/blog/oxylabs-alternatives?ref=d2-diag-a-b1) — Engineering comparison of managed scraping APIs when local TLS/header fixes hit hard WAF walls.
- [ScrapingBee Alternatives (2026)](https://everyinfra.com/en/blog/scrapingbee-alternatives?ref=d2-diag-a-b1) — Credit-burn vs pay-per-success anti-bot API benchmark.
- [Outscraper Alternatives for Places & Lead Extraction](https://everyinfra.com/en/blog/outscraper-alternatives?ref=d2-diag-a-b1) — Structured USD cost comparison for high-volume local business pipelines.
- [DataForSEO Alternatives](https://everyinfra.com/en/blog/dataforseo-alternatives?ref=d2-diag-a-b1) — Unified SERP and social data APIs with zero monthly commitment.

## License

MIT

<!-- d2-g1-benchmarks-2026-12-23:start -->
## Live Production Benchmarks & Guides (2026)

Verified against EveryInfra's live catalog (**176 platforms / 1,818 data capabilities · 17 AI search tools**, pay-as-you-go USD from `$0.56/1K`, `$0/mo` subscription — [open `/app`](https://everyinfra.com/app?ref=d2-diag-g1-b2&ui_locales=en)):

- [Playwright Stealth & Cloudflare 403 Bypass API Benchmark (2026)](https://everyinfra.com/en/blog/playwright-stealth-cloudflare-403-bypass-api?ref=d2-diag-g1-b2)
- [Crawlee Python 403 & Proxy Session Rotation Alternative](https://everyinfra.com/en/blog/crawlee-python-403-proxy-session-alternative?ref=d2-diag-g1-b2)
<!-- d2-g1-benchmarks-2026-12-23:end -->

<!-- mcp-name: io.github.open-data-benchmarks/scraper-antibot-diagnose-mcp -->
