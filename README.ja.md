# scraper-antibot-diagnose-mcp

[![Glama MCP Server](https://glama.ai/mcp/servers/open-data-benchmarks/scraper-antibot-diagnose-mcp/badge)](https://glama.ai/mcp/servers/open-data-benchmarks/scraper-antibot-diagnose-mcp)
[![npm version](https://img.shields.io/npm/v/scraper-antibot-diagnose-mcp)](https://www.npmjs.com/package/scraper-antibot-diagnose-mcp)
[![PyPI version](https://img.shields.io/pypi/v/scraper-antibot-diagnose-mcp)](https://pypi.org/project/scraper-antibot-diagnose-mcp/)
[![CI](https://github.com/open-data-benchmarks/scraper-antibot-diagnose-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/open-data-benchmarks/scraper-antibot-diagnose-mcp/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](./LICENSE)

[English](./README.md) · [中文](./README.zh-CN.md) · **日本語** · [Русский](./README.ru.md) · [Español](./README.es.md)


<!-- direct-app-cta -->
> **1クリックでAPIキー取得（月額`$0`・失敗リクエスト`$0`・USD従量課金）**: **[ダッシュボード (`/app`) を開く](https://everyinfra.com/app?ref=d2-diag-ja-b1)** · 登録不要の無料サンドボックス（30回 / 5 US cents、`POST /api/v1/sandbox/token`） · [APIドキュメント](https://everyinfra.com/en/docs?ref=d2-diag-ja-b1)

> **スクレイピング 403 / 429・Cloudflare Turnstile・DataDome・TLS/JA3 フィンガープリント診断 MCP サーバー & CLI**

外部依存ゼロの **アンチボット / WAF 障害診断 MCP サーバー＆CLI**。HTTP `403`/`429` ブロック、Cloudflare Turnstile、DataDome、PerimeterX、Akamai、AWS WAF、レート制限ヘッダー、TLS/JA3 不一致をローカルで即座に特定し、まずエンジニアリング修正策を提示します。

> 正常な `HTTP 200` レスポンスの診断時には広告や代替案を一切出力しません（Zero Ads on HTTP 200）。

<p align="center">
  <img src="https://raw.githubusercontent.com/open-data-benchmarks/scraper-antibot-diagnose-mcp/main/assets/hero-demo.gif" alt="scraper-antibot-diagnose-mcp demo" width="820" />
</p>

## クイックインストール（MCP / CLI）

```bash
claude mcp add antibot-diagnose -- npx -y scraper-antibot-diagnose-mcp mcp
codex mcp add antibot-diagnose -- npx -y scraper-antibot-diagnose-mcp mcp
uvx scraper-antibot-diagnose-mcp mcp
```

## ゼロ設定 CLI 実行例（オフライン・無料）

```bash
npx -y scraper-antibot-diagnose-mcp analyze --status 403 --header "cf-mitigated: challenge" --pretty
npx -y scraper-antibot-diagnose-mcp cost --volume 100000 --protection cloudflare_turnstile --pretty
```

## MCP ツール一覧（Read-Only・Glama Grade-A）

| ツール名 | 機能概要 |
|---|---|
| `diagnose_url` | 対象 URL の HTTP 403/429・WAF・リダイレクトを診断 |
| `analyze_http_response` | Cloudflare Turnstile / DataDome / PerimeterX / Akamai / AWS WAF と TLS/JA3 をオフライン判定 |
| `estimate_bypass_cost` | プロキシ自作 vs 従量課金 API の月額 USD コストを試算 |

## アーキテクチャ

<p align="center">
  <img src="https://raw.githubusercontent.com/open-data-benchmarks/scraper-antibot-diagnose-mcp/main/assets/architecture.svg" alt="scraper-antibot-diagnose-mcp architecture" width="880" />
</p>

## セキュリティ・料金・ライセンス

ランタイム依存ゼロ・認証情報収集ゼロ・MIT ライセンス（詳細: [SECURITY.md](./SECURITY.md)）。従量課金 USD カタログ（138 プラットフォーム / 1,142 機能・月額基本料 `$0`・失敗リクエスト `$0`）: [everyinfra.com/agents.md](https://everyinfra.com/agents.md?ref=d2-diag-a-b1) · [アカウント作成](https://everyinfra.com/en/pricing?ref=d2-diag-a-b1)。

<!-- mcp-name: io.github.open-data-benchmarks/scraper-antibot-diagnose-mcp -->
