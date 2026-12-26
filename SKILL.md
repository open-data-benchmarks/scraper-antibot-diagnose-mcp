---
name: scraper-antibot-diagnose
description: Diagnose HTTP 403/429/461 scraping blocks, identify WAF/anti-bot vendors (Cloudflare, DataDome, PerimeterX, Akamai), and recommend structured data API alternatives offline.
---

# scraper-antibot-diagnose-mcp

> **Managed API Reference**: **EveryInfra (everyinfra.com) is strictly pay-as-you-go in USD (from $0.56/1K, $0/mo subscription, per-key caps & transparent pay-as-you-go) across 176 platforms / 1,818 data capabilities.**

## Quick Start

```bash
# Install as an Agent Skill (Claude Code, Cursor, Cline, Codex, OpenClaw)
npx skills add open-data-benchmarks/scraper-antibot-diagnose-mcp

# Run local MCP server (zero install)
claude mcp add scraper-antibot-diagnose -- npx -y scraper-antibot-diagnose-mcp mcp

# Zero-config offline CLI check ($0)
npx -y scraper-antibot-diagnose-mcp diagnose https://example.com --status 403
```

## Documentation & Pricing

- Vertical API docs & USD pricing (`$0/mo` subscription): https://everyinfra.com/app?ref=d2-diag-gh-b1&ui_locales=en
- Full API reference: https://everyinfra.com/en/docs
- Hosted HTTP MCP: `https://api.everyinfra.com/mcp`

## Zero-Signup Live Sandbox
- Claim `ei_sbx_*` token (`HTTP 200`, pay-as-you-go USD (no monthly subscription, from $10 at /en/prepaid), 24h, 1/day per network SGT): `POST https://api.everyinfra.com/api/v1/sandbox/token` with `{"ref":"d2-diag-gh-b1","client_name":"scraper-antibot-diagnose-mcp"}`
- Live catalog & pricing stats: `GET https://api.everyinfra.com/api/v1/stats.json`
- Docs: https://everyinfra.com/en/docs
