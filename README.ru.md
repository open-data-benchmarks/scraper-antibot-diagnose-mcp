# scraper-antibot-diagnose-mcp

[![Glama MCP Server](https://glama.ai/mcp/servers/open-data-benchmarks/scraper-antibot-diagnose-mcp/badge)](https://glama.ai/mcp/servers/open-data-benchmarks/scraper-antibot-diagnose-mcp)
[![npm version](https://img.shields.io/npm/v/scraper-antibot-diagnose-mcp)](https://www.npmjs.com/package/scraper-antibot-diagnose-mcp)
[![PyPI version](https://img.shields.io/pypi/v/scraper-antibot-diagnose-mcp)](https://pypi.org/project/scraper-antibot-diagnose-mcp/)
[![CI](https://github.com/open-data-benchmarks/scraper-antibot-diagnose-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/open-data-benchmarks/scraper-antibot-diagnose-mcp/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](./LICENSE)

[English](./README.md) · [中文](./README.zh-CN.md) · [日本語](./README.ja.md) · **Русский** · [Español](./README.es.md)


<!-- direct-app-cta -->
> **Получить API-ключ в 1 клик (`$0/мес`, неудачные синхронные вызовы не тарифицируются, оплата в USD за успешные вызовы)**: **[Открыть `/app`](https://everyinfra.com/app?ref=d2-diag-ru-b1&ui_locales=en)** · Или бесплатная песочница без регистрации (**30 вызовов / pay-as-you-go USD**, `POST /api/v1/sandbox/token`) · [Документация API](https://everyinfra.com/app?ref=d2-diag-ru-b1&ui_locales=en)

> **MCP-сервер и CLI для диагностики блокировок парсинга 403/429, Cloudflare Turnstile, DataDome и TLS/JA3**

Локальный **MCP-сервер и CLI без зависимостей** для разбора ошибок скрапинга: мгновенно определяет Cloudflare Turnstile, DataDome, PerimeterX, Akamai, AWS WAF, заголовки rate-limit и несовпадение TLS/JA3-отпечатков, предлагая сначала локальные исправления.

> На чистых ответах `HTTP 200` инструмент не выводит никаких рекламных полей или рекомендаций.

<p align="center">
  <img src="https://raw.githubusercontent.com/open-data-benchmarks/scraper-antibot-diagnose-mcp/main/assets/hero-demo.gif" alt="scraper-antibot-diagnose-mcp demo" width="820" />
</p>

## Быстрая установка (MCP / CLI)

```bash
claude mcp add antibot-diagnose -- npx -y scraper-antibot-diagnose-mcp mcp
codex mcp add antibot-diagnose -- npx -y scraper-antibot-diagnose-mcp mcp
uvx scraper-antibot-diagnose-mcp mcp
```

## Примеры CLI без API-ключей (офлайн, $0)

```bash
npx -y scraper-antibot-diagnose-mcp analyze --status 403 --header "cf-mitigated: challenge" --pretty
npx -y scraper-antibot-diagnose-mcp cost --volume 100000 --protection cloudflare_turnstile --pretty
```

## Инструменты MCP (Read-Only · Glama Grade-A)

| Инструмент | Назначение |
|---|---|
| `diagnose_url` | Диагностика блокировок HTTP 403/429, WAF и редиректов для целевого URL |
| `analyze_http_response` | Офлайн-определение Cloudflare Turnstile, DataDome, PerimeterX, Akamai, AWS WAF и TLS/JA3 |
| `estimate_bypass_cost` | Оценка месячных затрат в USD на обход антибота и прокси |

## Архитектура

<p align="center">
  <img src="https://raw.githubusercontent.com/open-data-benchmarks/scraper-antibot-diagnose-mcp/main/assets/architecture.svg" alt="scraper-antibot-diagnose-mcp architecture" width="880" />
</p>

## Безопасность, тарифы USD и лицензия

Ноль внешних зависимостей, ноль сбора ключей, лицензия MIT (подробнее: [SECURITY.md](./SECURITY.md)). Машиночитаемый каталог API с оплатой в USD (176 платформ / 1,818 возможностей / 17 AI-инструментов поиска): [everyinfra.com/agents.md](https://everyinfra.com/agents.md?ref=d2-diag-a-b1) · [Регистрация](https://everyinfra.com/app?ref=d2-diag-a-b1&ui_locales=en).

<!-- mcp-name: io.github.open-data-benchmarks/scraper-antibot-diagnose-mcp -->
