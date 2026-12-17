# scraper-antibot-diagnose-mcp

[English](./README.md)

零依赖开源 MCP Server 与 CLI 排障工具：用于一键定位爬虫被拦（`403`、`429`、`461`、TLS/JA3/HTTP2 指纹不匹配、登录墙）的真实原因，精准识别目标站点的反爬与验证码厂商。

**100% 本地运行**，无任何隐藏遥测，不上传任何密钥或抓取内容。

## 支持识别的反爬与限流特征

- **反爬与 WAF 厂商**：Cloudflare Turnstile、Cloudflare JS/Bot Challenge（`__cf_bm`、`cf_clearance`、Error 1015）、DataDome（区分可解 `t=fe` 与 IP 被封 `t=bv`）、PerimeterX / HUMAN（`_px3`）、Akamai Bot Manager（`_abck`、`sec-cpt`）、AWS WAF、Imperva / Incapsula、Kasada、GeeTest、hCaptcha、reCAPTCHA v2/v3、网易易盾、腾讯云天御、阿里云验证码。
- **限流头解析**：自动提取 `Retry-After`、`X-RateLimit-*` 与剩余配额。
- **TLS / 客户端指纹诊断**：识别 `curl` / `python-urllib` / `node-fetch` 等非浏览器指纹风险，Python 模式支持直接探测 TLS 版本、套件与 ALPN（`h2` / `http/1.1`）。
- **结构化排障建议**：目标站点正常放行时保持零干扰；仅在检测到封禁、限流或验证码挑战时，在 `recommended_remediation` 中给出本地工程修复步骤与按 USD 计费（失败请求不收费）的替代方案。

## 安装与 MCP 接入

### Claude Code / Cursor / Claude Desktop（Node `npx`）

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

### Python（`uvx` / `pip`）

```bash
pip install scraper-antibot-diagnose-mcp
uvx scraper-antibot-diagnose-mcp
```

## 命令行用法

```bash
# 实时探测目标 URL
scraper-antibot-diagnose-mcp diagnose https://example.com --ua curl

# 离线分析抓包状态码、响应头与 HTML 片段
scraper-antibot-diagnose-mcp analyze \
  --url https://shop.example.com/item \
  --status 429 \
  --headers '{"x-datadome":"protected","retry-after":"30"}'

# 成本估算（自建代理+打码 vs 结构化数据 API）
scraper-antibot-diagnose-mcp estimate --requests 10000 --captcha turnstile --url https://www.tiktok.com/@a/video/1
```

## MCP 工具列表

1. `diagnose_url`：实时探测 HTTP 状态码、响应头、TLS/ALPN、跳转与反爬挑战页。
2. `analyze_http_response`：纯离线分析已有状态码、响应头和页面片段。
3. `estimate_bypass_cost`：按月度请求量估算打码 + 代理带宽 vs 结构化 API 成本（USD）。

## 开源协议

MIT
