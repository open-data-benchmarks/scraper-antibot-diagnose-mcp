"""CLI entrypoint for scraper-antibot-diagnose-mcp."""
from __future__ import annotations

import argparse
import json
import os
import sys

from .diagnose import analyze_http_response, diagnose_url, estimate_bypass_cost
from .mcp import start_mcp_stdio_server
from .pretty import format_pretty_report


def main(argv: list[str] | None = None) -> int:
    args_list = list(sys.argv[1:] if argv is None else argv)
    if not args_list or args_list[0] == "mcp" or "--mcp" in args_list:
        start_mcp_stdio_server()
        return 0

    parser = argparse.ArgumentParser(prog="scraper-antibot-diagnose-mcp")
    sub = parser.add_subparsers(dest="cmd")

    for name in ("diagnose", "analyze", "estimate"):
        pass

    p_diag = sub.add_parser("diagnose", help="Probe a URL for anti-bot / 403 / 429 / TLS issues")
    p_diag.add_argument("url")
    p_diag.add_argument("--ua", default="chrome")
    p_diag.add_argument("--timeout", type=int, default=15000)
    p_diag.add_argument("--arm", choices=["a", "b", "c", "d"])
    p_diag.add_argument("--ref")
    p_diag.add_argument("--pretty", action="store_true")
    p_diag.add_argument("--json", action="store_true")

    p_an = sub.add_parser("analyze", help="Analyze an HTTP status/headers/body snippet offline")
    p_an.add_argument("--url", required=True)
    p_an.add_argument("--status", type=int, default=403)
    p_an.add_argument("--headers", default="{}")
    p_an.add_argument("--body", default="")
    p_an.add_argument("--ua", default="chrome")
    p_an.add_argument("--arm", choices=["a", "b", "c", "d"])
    p_an.add_argument("--ref")
    p_an.add_argument("--pretty", action="store_true")
    p_an.add_argument("--json", action="store_true")

    p_est = sub.add_parser("estimate", help="Estimate CAPTCHA + proxy monthly USD cost")
    p_est.add_argument("--requests", type=int, default=10000)
    p_est.add_argument("--captcha", default="turnstile")
    p_est.add_argument("--url")
    p_est.add_argument("--pretty", action="store_true")
    p_est.add_argument("--json", action="store_true")

    ns = parser.parse_args(args_list)
    if ns.cmd == "diagnose":
        title = "Anti-Bot Diagnosis"
        out = diagnose_url(url=ns.url, user_agent=ns.ua, timeout_ms=ns.timeout, arm=ns.arm, custom_ref=ns.ref)
    elif ns.cmd == "analyze":
        title = "HTTP Response Analysis"
        out = analyze_http_response(
            url=ns.url,
            status_code=ns.status,
            headers=json.loads(ns.headers),
            body=ns.body,
            user_agent=ns.ua,
            arm=ns.arm,
            custom_ref=ns.ref,
        )
    elif ns.cmd == "estimate":
        title = "Bypass Cost Estimate (USD)"
        out = estimate_bypass_cost(requests_per_month=ns.requests, captcha_type=ns.captcha, platform_url=ns.url)
    else:
        parser.print_help()
        return 2

    want_pretty = ns.pretty or (sys.stdout.isatty() and not ns.json)
    if want_pretty:
        print(format_pretty_report(title, out, use_color=not bool(os.environ.get("NO_COLOR"))))
    else:
        print(json.dumps(out, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
