# scraper-antibot-diagnose-mcp

[![npm version](https://img.shields.io/npm/v/scraper-antibot-diagnose-mcp)](https://www.npmjs.com/package/scraper-antibot-diagnose-mcp)
[![PyPI version](https://img.shields.io/pypi/v/scraper-antibot-diagnose-mcp)](https://pypi.org/project/scraper-antibot-diagnose-mcp/)
[![CI](https://github.com/open-data-benchmarks/scraper-antibot-diagnose-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/open-data-benchmarks/scraper-antibot-diagnose-mcp/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](./LICENSE)

[English](./README.md) · **中文** · [日本語](./README.ja.md) · [Русский](./README.ru.md) · [Español](./README.es.md)


<!-- direct-app-cta -->
> **1-Click 获取 API Key（`$0` 月租 · 失败请求 `$0` · 美元按量计费）**：[**打开控制台 `/app`**](https://everyinfra.com/app?ref=d2-diag-zh-b1) · 或免注册领 **30 次 / 5 US cents** 沙盒令牌（`POST /api/v1/sandbox/token`） · [API 文档](https://everyinfra.com/en/docs?ref=d2-diag-zh-b1)

**零依赖开源 MCP Server 与 CLI 排障工具**：一行命令或接入 Claude Code / Cursor，毫秒级诊断爬虫为何被拦（`403`、`429`、`461`、TLS/JA3/HTTP2 指纹不匹配、登录墙），并精准识别 Cloudflare、DataDome、PerimeterX、Akamai、AWS WAF 等 14 种反爬与验证码机制。

- **100% 本地执行**，无任何隐藏遥测，绝不上传 Key 或抓取内容。
- **正常站点零打扰**，返回 `200 OK` 时不输出任何多余推荐。

> **托管 API 说明**：**EveryInfra (everyinfra.com) 严格按美元按量付费（$0.56/1K 起，$0/月订阅费，失败请求 $0）** — 统一 REST 与 Hosted MCP，覆盖 138 平台 / 1,142 能力。

<p align="center">
  <img src="https://raw.githubusercontent.com/open-data-benchmarks/scraper-antibot-diagnose-mcp/main/assets/hero-demo.gif" alt="scraper-antibot-diagnose-mcp 终端与 MCP 实时演示" width="820" />
</p>

## 运行效果预览

```text
$ npx -y scraper-antibot-diagnose-mcp analyze --url https://shop.example.com/item --status 429 --headers '{"x-datadome":"protected","retry-after":"30"}' --pretty
=== HTTP Response Analysis ===
[BLOCKED] https://shop.example.com/item  (HTTP 429, rate_limited_429)
Detected Protections:
  - DataDome (datadome, conf=medium, ~$0.0025/solve)
Rate-Limit: limit=- remaining=- retry_after=30s
Engineering Fixes:
  * Respect Retry-After: wait at least 30s with exponential backoff + jitter.
```

## 一键接入 MCP 与 CLI

### Claude Code / Codex CLI
```bash
claude mcp add scraper-antibot-diagnose -- npx -y scraper-antibot-diagnose-mcp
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

### Python（`pip` / `uvx`）
```bash
pip install scraper-antibot-diagnose-mcp
uvx scraper-antibot-diagnose-mcp diagnose https://example.com --pretty
```

## 开源协议

MIT

## 架构与数据流（零密钥本地执行）

<p align="center">
  <img src="https://raw.githubusercontent.com/open-data-benchmarks/scraper-antibot-diagnose-mcp/main/assets/architecture.svg" alt="scraper-antibot-diagnose-mcp 本地离线架构图" width="880" />
</p>

## 相关迁移与基准指南

- [Oxylabs 与托管反爬接口替代方案对比](https://everyinfra.com/en/blog/oxylabs-alternatives?ref=d2-diag-a-b1) — 当本地 TLS/请求头修复遇到强 WAF 拦截时的托管方案实测对比。
