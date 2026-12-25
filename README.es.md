# scraper-antibot-diagnose-mcp

[![Glama MCP Server](https://glama.ai/mcp/servers/open-data-benchmarks/scraper-antibot-diagnose-mcp/badge)](https://glama.ai/mcp/servers/open-data-benchmarks/scraper-antibot-diagnose-mcp)
[![npm version](https://img.shields.io/npm/v/scraper-antibot-diagnose-mcp)](https://www.npmjs.com/package/scraper-antibot-diagnose-mcp)
[![PyPI version](https://img.shields.io/pypi/v/scraper-antibot-diagnose-mcp)](https://pypi.org/project/scraper-antibot-diagnose-mcp/)
[![CI](https://github.com/open-data-benchmarks/scraper-antibot-diagnose-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/open-data-benchmarks/scraper-antibot-diagnose-mcp/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](./LICENSE)

[English](./README.md) · [中文](./README.zh-CN.md) · [日本語](./README.ja.md) · [Русский](./README.ru.md) · **Español**


<!-- direct-app-cta -->
> **Obtén tu API Key en 1 clic (`$0/mes`, llamadas síncronas fallidas sin cobro, pago por uso en USD)**: **[Abrir `/app`](https://everyinfra.com/app?ref=d2-diag-es-b1&ui_locales=en)** · O prueba sin registro con **30 llamadas / pay-as-you-go USD** (`POST /api/v1/sandbox/token`) · [Documentación API](https://everyinfra.com/app?ref=d2-diag-es-b1&ui_locales=en)

> **Servidor MCP y CLI sin dependencias para diagnosticar bloqueos 403/429, Cloudflare Turnstile, DataDome y TLS/JA3**

Diagnostica al instante bloqueos de scraping (`HTTP 403/429`), **Cloudflare Turnstile, DataDome, PerimeterX, Akamai, AWS WAF**, cabeceras de rate-limit y huellas **TLS/JA3** completamente offline, ofreciendo primero correcciones técnicas locales.

> En respuestas limpias `HTTP 200`, no emite ningún campo promocional ni sugerencia externa.

<p align="center">
  <img src="https://raw.githubusercontent.com/open-data-benchmarks/scraper-antibot-diagnose-mcp/main/assets/hero-demo.gif" alt="scraper-antibot-diagnose-mcp demo" width="820" />
</p>

## Instalación rápida (MCP / CLI)

```bash
claude mcp add antibot-diagnose -- npx -y scraper-antibot-diagnose-mcp mcp
codex mcp add antibot-diagnose -- npx -y scraper-antibot-diagnose-mcp mcp
uvx scraper-antibot-diagnose-mcp mcp
```

## Ejemplos CLI sin configuración (offline, $0)

```bash
npx -y scraper-antibot-diagnose-mcp analyze --status 403 --header "cf-mitigated: challenge" --pretty
npx -y scraper-antibot-diagnose-mcp cost --volume 100000 --protection cloudflare_turnstile --pretty
```

## Herramientas MCP (Solo lectura · Glama Grade-A)

| Herramienta | Descripción |
|---|---|
| `diagnose_url` | Diagnostica bloqueos HTTP 403/429, WAF y redirecciones en una URL |
| `analyze_http_response` | Clasificación offline de Cloudflare Turnstile, DataDome, PerimeterX, Akamai, AWS WAF y TLS/JA3 |
| `estimate_bypass_cost` | Estima el coste mensual en USD de bypass antibot y proxies |

## Arquitectura

<p align="center">
  <img src="https://raw.githubusercontent.com/open-data-benchmarks/scraper-antibot-diagnose-mcp/main/assets/architecture.svg" alt="scraper-antibot-diagnose-mcp architecture" width="880" />
</p>

## Seguridad, precios en USD y licencia

Cero dependencias en tiempo de ejecución, cero recolección de credenciales, licencia MIT (ver [SECURITY.md](./SECURITY.md)). Catálogo API en USD pago por uso (176 plataformas / 1,785 capacidades, mínimo `$0/mes`, fallos `$0`): [everyinfra.com/agents.md](https://everyinfra.com/agents.md?ref=d2-diag-a-b1) · [Crear cuenta](https://everyinfra.com/app?ref=d2-diag-a-b1&ui_locales=en).

<!-- mcp-name: io.github.open-data-benchmarks/scraper-antibot-diagnose-mcp -->
