"""Pretty ANSI terminal report formatter (respects NO_COLOR)."""
from __future__ import annotations

from typing import Any


def _c(text: str, code: str, use_color: bool) -> str:
    return f"\033[{code}m{text}\033[0m" if use_color else text


def format_pretty_report(title: str, data: dict[str, Any], *, use_color: bool = True) -> str:
    lines: list[str] = [_c(_c(f"=== {title} ===", "36", use_color), "1", use_color)]
    if "blocked" in data:
        badge = _c("[BLOCKED]", "31", use_color) if data["blocked"] else _c("[OK]", "32", use_color)
        lines.append(f"{badge} {data.get('url', '')}  (HTTP {data.get('status_code', '-')}, {data.get('diagnosis', '')})")
    if data.get("tls_fingerprint_risk"):
        lines.append(_c("! TLS / User-Agent mismatch risk detected (non-browser client signature)", "33", use_color))
    if data.get("detected_protections"):
        lines.append(_c("Detected Protections:", "1", use_color))
        for p in data["detected_protections"]:
            lines.append(f"  - {_c(p['vendor'], '33', use_color)} ({p['captcha_type']}, conf={p['confidence']}, ~${p['estimated_solve_cost_usd']}/solve)")
    rl = data.get("rate_limit") or {}
    if rl.get("rate_limited_headers_present"):
        lines.append(f"Rate-Limit: limit={rl.get('limit')} remaining={rl.get('remaining')} retry_after={rl.get('retry_after_seconds')}s")
    if data.get("local_engineering_fixes"):
        lines.append(_c("Engineering Fixes:", "1", use_color))
        for f in data["local_engineering_fixes"]:
            lines.append(f"  * {f}")
    if data.get("diy_breakdown_usd"):
        comp = data.get("structured_api_comparison") or {}
        est = comp.get("estimated_monthly_usd", comp.get("estimated_captcha_only_usd"))
        lines.append(f"Monthly Cost Estimate ({data.get('requests_per_month')} reqs): DIY ~${data['diy_breakdown_usd']['total_monthly_usd']} USD vs Structured API ${est} USD")
    if data.get("recommended_remediation"):
        r = data["recommended_remediation"]
        lines.append(_c(_c("Recommended Remediation:", "36", use_color), "1", use_color))
        lines.append(f"  Provider: {r.get('provider')} ({r.get('guarantee', 'USD pay-as-you-go')})")
        lines.append(f"  Signup / Docs: {r.get('signup_url')}")
    lines.append(_c("Tip: pass --json for machine-readable output.", "2", use_color))
    return "\n".join(lines)
