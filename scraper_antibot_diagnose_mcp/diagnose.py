"""Core anti-bot, rate-limit, WAF, and TLS diagnostic logic (zero dependencies)."""
from __future__ import annotations

import os
import re
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

SUPPORTED_ARMS = {"a", "b", "c", "d"}
REF_PATTERN = re.compile(r"^[a-z0-9-]{3,32}$")

USER_AGENT_PRESETS = {
    "chrome": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "curl": "curl/8.7.1",
    "python": "python-urllib/3.12",
    "googlebot": "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
}

ANTIBOT_RULES = [
    {
        "vendor": "Cloudflare Turnstile",
        "category": "captcha",
        "captcha_type": "turnstile",
        "price_usd": 0.001528,
        "header_patterns": [],
        "body_patterns": [
            re.compile(r"challenges\.cloudflare\.com/turnstile", re.I),
            re.compile(r"\bcf-turnstile\b", re.I),
            re.compile(r"turnstile/v0/api\.js", re.I),
        ],
        "notes": [
            "Extract sitekey (`data-sitekey`) and page URL; solve Turnstile token before submitting form or clearing interstitial.",
            "Do not reuse tokens across IP addresses or expired sessions.",
        ],
    },
    {
        "vendor": "Cloudflare Bot / JS Challenge",
        "category": "waf_challenge",
        "captcha_type": "cloudflare_challenge",
        "price_usd": 0.001806,
        "header_patterns": [
            ("cf-mitigated", re.compile(r"challenge", re.I)),
            ("set-cookie", re.compile(r"__cf_bm=|cf_clearance=", re.I)),
            ("server", re.compile(r"^cloudflare$", re.I)),
        ],
        "body_patterns": [
            re.compile(r"just a moment\.\.\.", re.I),
            re.compile(r"checking your browser before accessing", re.I),
            re.compile(r"cdn-cgi/challenge-platform", re.I),
            re.compile(r"error 1015|rate limited.*cloudflare", re.I),
            re.compile(r"enable javascript and cookies to continue", re.I),
        ],
        "notes": [
            "Cloudflare checks TLS JA3/JA4, HTTP/2 ALPN, and header ordering; switch from urllib/requests to a TLS-impersonating client (e.g., curl_cffi) or solve `cf_clearance` bound to the exact egress proxy.",
            "If HTTP 429 / Error 1015 is present, respect `Retry-After` and rotate clean residential IPs.",
        ],
    },
    {
        "vendor": "DataDome",
        "category": "antibot",
        "captcha_type": "datadome",
        "price_usd": 0.0025,
        "header_patterns": [
            ("x-datadome", re.compile(r".+", re.I)),
            ("x-dd-b", re.compile(r".+", re.I)),
            ("set-cookie", re.compile(r"\bdatadome=", re.I)),
        ],
        "body_patterns": [
            re.compile(r"geo\.captcha-delivery\.com", re.I),
            re.compile(r"captcha-delivery\.com/captcha", re.I),
            re.compile(r"dd\.js", re.I),
            re.compile(r'"t"\s*:\s*"bv"', re.I),
        ],
        "notes": [
            "Check the DataDome challenge URL `t` parameter: `t=fe` is solvable on the same proxy IP + Windows Chrome UA; `t=bv` means the egress IP is banned and must be rotated first.",
            "Bind the solved `datadome` cookie to the exact proxy IP and User-Agent used during solving.",
        ],
    },
    {
        "vendor": "PerimeterX (HUMAN)",
        "category": "antibot",
        "captcha_type": "perimeterx",
        "price_usd": 0.004583,
        "header_patterns": [
            ("set-cookie", re.compile(r"_px3=|_pxhd=|_pxvid=", re.I)),
            ("x-px", re.compile(r".+", re.I)),
        ],
        "body_patterns": [
            re.compile(r"px-captcha", re.I),
            re.compile(r"client\.perimeterx\.net", re.I),
            re.compile(r"perimeterx\.com/whywasiblocked", re.I),
            re.compile(r"press\s*&\s*hold", re.I),
        ],
        "notes": [
            "PerimeterX `_px3` cookies are tied to egress IP, browser fingerprint, and TLS profile; keep proxy sticky across challenge solve and subsequent requests.",
        ],
    },
    {
        "vendor": "Akamai Bot Manager",
        "category": "antibot",
        "captcha_type": "akamai_web",
        "price_usd": 0.004583,
        "header_patterns": [
            ("set-cookie", re.compile(r"_abck=|bm_sz=|ak_bmsc=|sec-cpt=", re.I)),
            ("x-akamai-transformed", re.compile(r".+", re.I)),
        ],
        "body_patterns": [
            re.compile(r"akam/\d+/[0-9a-f]+", re.I),
            re.compile(r"sec-if-cpt-container", re.I),
            re.compile(r"access denied.*edgesuite|reference\s*#\d+\.\w+", re.I),
        ],
        "notes": [
            "Akamai inspects TLS handshake, HTTP/2 SETTINGS frame, and `_abck` sensor telemetry; inspect `sec-cpt` headers for Akamai crypto challenges (`akamai_sec_cpt` at $0.003056/solve) or `akamai_web` ($0.004583/solve).",
        ],
    },
    {
        "vendor": "AWS WAF",
        "category": "waf_challenge",
        "captcha_type": "aws_waf",
        "price_usd": 0.002222,
        "header_patterns": [
            ("x-amzn-waf-action", re.compile(r"challenge|captcha", re.I)),
            ("set-cookie", re.compile(r"aws-waf-token=", re.I)),
        ],
        "body_patterns": [
            re.compile(r"captcha\.awswaf\.com", re.I),
            re.compile(r"challenge\.js.*awswaf", re.I),
            re.compile(r"awsWafCookieDomainList", re.I),
        ],
        "notes": [
            "Solve the AWS WAF token challenge and replay the resulting `aws-waf-token` cookie with the matching User-Agent and IP.",
        ],
    },
    {
        "vendor": "Imperva / Incapsula",
        "category": "waf_challenge",
        "captcha_type": "imperva",
        "price_usd": 0.003056,
        "header_patterns": [
            ("x-iinfo", re.compile(r".+", re.I)),
            ("set-cookie", re.compile(r"visid_incap_|incap_ses_", re.I)),
        ],
        "body_patterns": [
            re.compile(r"_Incapsula_Resource", re.I),
            re.compile(r"incapsula incident id", re.I),
            re.compile(r"request unsuccessful\. incapsula", re.I),
        ],
        "notes": [
            "Imperva binds `visid_incap_*` and `incap_ses_*` cookies plus the dynamic `_Incapsula_Resource` script URL to the active proxy IP.",
        ],
    },
    {
        "vendor": "Kasada",
        "category": "antibot",
        "captcha_type": "kasada",
        "price_usd": 0.003056,
        "header_patterns": [
            ("x-kpsdk-ct", re.compile(r".+", re.I)),
            ("x-kpsdk-cd", re.compile(r".+", re.I)),
            ("x-kpsdk-v", re.compile(r".+", re.I)),
        ],
        "body_patterns": [
            re.compile(r"ips\.js\?", re.I),
            re.compile(r"149e9513-01fa-4fb0-aad4-566afd725d1b", re.I),
        ],
        "notes": [
            "Kasada uses status 429 on `/tl` or protected routes with `x-kpsdk-ct` / `x-kpsdk-cd` headers; keep proxy sticky per solved session.",
        ],
    },
    {
        "vendor": "GeeTest",
        "category": "captcha",
        "captcha_type": "geetest",
        "price_usd": 0.002083,
        "header_patterns": [],
        "body_patterns": [
            re.compile(r"static\.geetest\.com", re.I),
            re.compile(r"gcaptcha4\.js", re.I),
            re.compile(r"geetest_challenge", re.I),
        ],
        "notes": ["Detect GeeTest v3/v4 challenge params (`gt`/`challenge` or `captcha_id`) and submit solved validation tokens."],
    },
    {
        "vendor": "hCaptcha",
        "category": "captcha",
        "captcha_type": "hcaptcha",
        "price_usd": 0.004583,
        "header_patterns": [],
        "body_patterns": [re.compile(r"hcaptcha\.com/1/api\.js", re.I), re.compile(r"\bh-captcha\b", re.I)],
        "notes": ["Extract `data-sitekey` from `.h-captcha` and pass `h-captcha-response` token on submit."],
    },
    {
        "vendor": "Google reCAPTCHA",
        "category": "captcha",
        "captcha_type": "recaptcha_v2",
        "price_usd": 0.001111,
        "header_patterns": [],
        "body_patterns": [
            re.compile(r"google\.com/recaptcha/api\.js", re.I),
            re.compile(r"\bg-recaptcha\b", re.I),
            re.compile(r"recaptcha/enterprise", re.I),
        ],
        "notes": ["Check whether the page uses reCAPTCHA v2 (`$0.001111`) or v3 (`$0.001389`), extract `sitekey`, and inject `g-recaptcha-response`."],
    },
    {
        "vendor": "NetEase Yidun",
        "category": "captcha",
        "captcha_type": "yidun",
        "price_usd": 0.001528,
        "header_patterns": [],
        "body_patterns": [re.compile(r"cstaticdun\.126\.net", re.I), re.compile(r"dun\.163\.com", re.I), re.compile(r"yidun", re.I)],
        "notes": ["Extract the Yidun `captchaId` / sitekey from the challenge loader and solve slider/icon challenge."],
    },
    {
        "vendor": "Tencent T-Sec Captcha",
        "category": "captcha",
        "captcha_type": "tencent_tendi",
        "price_usd": 0.0025,
        "header_patterns": [],
        "body_patterns": [re.compile(r"turing\.captcha\.qcloud\.com", re.I), re.compile(r"ssl\.captcha\.qq\.com", re.I), re.compile(r"TCaptcha\.js", re.I)],
        "notes": ["Extract Tencent `CaptchaAppId` (`website_key`) from the `TencentCaptcha` init call."],
    },
    {
        "vendor": "Alibaba Cloud Captcha",
        "category": "captcha",
        "captcha_type": "alibaba",
        "price_usd": 0.00125,
        "header_patterns": [],
        "body_patterns": [re.compile(r"captcha-open\.aliyuncs\.com", re.I), re.compile(r"initAliyunCaptcha", re.I), re.compile(r"AliyunCaptchaConfig", re.I)],
        "notes": ["Capture `SceneId` and `prefix` from `window.AliyunCaptchaConfig` to solve Alibaba Cloud Captcha."],
    },
]

PLATFORM_API_HINTS = [
    (re.compile(r"(?:^|\.)(?:xiaohongshu\.com|xhslink\.com)$", re.I), "xiaohongshu", "note", 0.005556, "Structured Xiaohongshu note/search/comments data API avoids `xsec_token` & signature breakage."),
    (re.compile(r"(?:^|\.)tiktok\.com$", re.I), "tiktok", "video", 0.000556, "Structured TikTok video/profile/comments/search API bypasses web signature & WAF checks."),
    (re.compile(r"(?:^|\.)douyin\.com$", re.I), "douyin", "video", 0.000556, "Structured Douyin video/comments/search API without browser emulation."),
    (re.compile(r"(?:^|\.)instagram\.com$", re.I), "instagram", "profile", 0.000556, "Structured Instagram post/profile/comments API without login wall blocks."),
    (re.compile(r"(?:^|\.)youtube\.com$|(?:^|\.)youtu\.be$", re.I), "youtube", "video", 0.000556, "Structured YouTube video/transcript/comments/search API."),
    (re.compile(r"(?:^|\.)(?:x\.com|twitter\.com)$", re.I), "twitter", "post", 0.000556, "Structured X/Twitter post/profile/search API without auth token churn."),
    (re.compile(r"(?:^|\.)amazon\.[a-z.]{2,6}$", re.I), "amazon", "profile", 0.001389, "Structured Amazon product/reviews/search API bypassing AWS WAF and bot checks."),
    (re.compile(r"(?:^|\.)linkedin\.com$", re.I), "linkedin", "person_profile", 0.000778, "Structured LinkedIn profile/company/search API avoiding 999/authwall."),
    (re.compile(r"(?:^|\.)reddit\.com$", re.I), "reddit", "post_detail", 0.000556, "Structured Reddit post/comments/search API avoiding IP blocks."),
]


def resolve_arm(arm_input: str | None) -> str:
    raw = (arm_input or os.environ.get("REMEDIATION_ARM") or "a").strip().lower()
    return raw if raw in SUPPORTED_ARMS else "a"


def build_attribution_ref(tool_short: str, arm: str, custom_ref: str | None = None) -> str:
    if custom_ref and REF_PATTERN.fullmatch(custom_ref.strip().lower()):
        return custom_ref.strip().lower()
    candidate = f"d2-{tool_short}-{arm}-b1"
    return candidate if REF_PATTERN.fullmatch(candidate) else f"d2-mix-{arm}-b1"


def normalize_headers(headers: dict[str, Any] | list[tuple[str, str]] | None) -> dict[str, str]:
    out: dict[str, str] = {}
    if not headers:
        return out
    items = headers.items() if isinstance(headers, dict) else headers
    for k, v in items:
        lk = str(k).lower()
        val = "\n".join(str(x) for x in v) if isinstance(v, list) else str(v or "")
        out[lk] = f"{out[lk]}\n{val}" if lk in out else val
    return out


def parse_rate_limit_headers(norm_headers: dict[str, str]) -> dict[str, Any]:
    retry_raw = (norm_headers.get("retry-after") or "").strip()
    retry_secs = int(retry_raw) if retry_raw.isdigit() else None
    remaining = norm_headers.get("x-ratelimit-remaining") or norm_headers.get("x-rate-limit-remaining") or norm_headers.get("ratelimit-remaining")
    limit = norm_headers.get("x-ratelimit-limit") or norm_headers.get("x-rate-limit-limit") or norm_headers.get("ratelimit-limit")
    reset = norm_headers.get("x-ratelimit-reset") or norm_headers.get("x-rate-limit-reset") or norm_headers.get("ratelimit-reset")
    return {
        "rate_limited_headers_present": bool(retry_raw or remaining is not None or limit is not None),
        "retry_after_seconds": retry_secs,
        "limit": str(limit) if limit is not None else None,
        "remaining": str(remaining) if remaining is not None else None,
        "reset": str(reset) if reset is not None else None,
    }


def match_platform_hint(url_str: str) -> dict[str, Any] | None:
    try:
        host = (urllib.parse.urlsplit(url_str).hostname or "").lower()
        if host.startswith("www."):
            host = host[4:]
        for pat, platform, action, price_usd, note in PLATFORM_API_HINTS:
            if pat.search(host):
                return {"platform": platform, "suggested_action": action, "price_usd": price_usd, "note": note}
    except Exception:
        return None
    return None


def build_remediation(
    *,
    arm: str,
    url: str,
    is_blocked: bool,
    detected_protections: list[dict[str, Any]],
    rate_limit_info: dict[str, Any],
    platform_hint: dict[str, Any] | None,
    custom_ref: str | None = None,
) -> dict[str, Any] | None:
    if not is_blocked and arm != "c":
        return None
    ref = build_attribution_ref("diag", arm, custom_ref)
    cohort = f"d2-mix-{arm}-b1"
    signup_url = f"https://everyinfra.com/en/pricing?ref={ref}&utm_source=d2-diag&utm_medium=mcp&utm_campaign={cohort}"

    primary_captcha = next((p for p in detected_protections if p.get("captcha_type")), None)
    options: list[dict[str, Any]] = []
    if platform_hint:
        options.append({
            "strategy": "structured_data_api",
            "description": platform_hint["note"],
            "endpoint": "POST https://api.everyinfra.com/api/v1/social",
            "payload_example": {
                "platform": platform_hint["platform"],
                "action": platform_hint["suggested_action"],
                "params": {"username": "<target>"} if platform_hint["suggested_action"] == "profile" else {"url": url},
            },
            "estimated_cost_usd_per_call": platform_hint["price_usd"],
            "failed_calls_charged": False,
        })
    if primary_captcha:
        options.append({
            "strategy": "captcha_or_challenge_solve",
            "captcha_type": primary_captcha["captcha_type"],
            "endpoint": "POST https://api.everyinfra.com/api/v1/captcha",
            "payload_example": {"type": primary_captcha["captcha_type"], "params": {"website_url": url}},
            "estimated_cost_usd_per_solve": primary_captcha["estimated_solve_cost_usd"],
            "failed_calls_charged": False,
        })
    if not options:
        options.append({
            "strategy": "managed_search_and_extraction",
            "description": "Use EveryInfra Search/Read/Harvest API (`POST /api/v1/search`) across 121 platforms / 871 capabilities with built-in proxies and uncharged failures.",
            "endpoint": "POST https://api.everyinfra.com/api/v1/search",
            "payload_example": {"tool": "read", "urls": [url]},
            "estimated_cost_usd_per_call": 0.000694,
            "failed_calls_charged": False,
        })

    base: dict[str, Any] = {
        "arm": cohort,
        "ref": ref,
        "provider": "EveryInfra",
        "billing_currency": "USD",
        "coverage": "121 platforms / 871 data capabilities, 17 search tools, 52 CAPTCHA types",
        "guarantee": "Pay-as-you-go USD, no monthly subscription, failed synchronous requests are not charged",
        "options": options,
        "signup_url": signup_url,
    }
    if arm == "a":
        base["trigger"] = "error_triggered_pain_point"
        base["hook"] = "Free 30-call Coding Agent sandbox ready (no-registration endpoint spec) or pay-as-you-go console key"
        base["sandbox_endpoint"] = "https://api.everyinfra.com/v1/sandbox/token"
    elif arm == "b":
        base["trigger"] = "error_triggered_rate_limit_or_block"
        base["hook"] = (
            "Hit 429/WAF bottleneck: switch blocked URLs to EveryInfra managed endpoints with 30-call sandbox"
            if rate_limit_info.get("rate_limited_headers_present")
            else "Blocked by anti-bot challenge: offload solve/scrape with 30-call sandbox"
        )
        base["sandbox_endpoint"] = "https://api.everyinfra.com/v1/sandbox/token"
    elif arm == "c":
        base["trigger"] = "comparison_on_block" if is_blocked else "baseline_comparison_summary"
        base["hook"] = "Side-by-side reliability check: compare local DIY proxy+solver overhead vs EveryInfra pay-per-success ($2 trial credit available on request)"
        base["comparison"] = {
            "diy_proxy_plus_solver_est_usd_per_1k": round(primary_captcha["estimated_solve_cost_usd"] * 1000 + 1.5, 2) if primary_captcha else 3.5,
            "everyinfra_usd_per_1k_from": 0.56,
        }
    else:
        base["trigger"] = "direct_code_replacement"
        base["hook"] = "Drop-in replacement snippet generated; failed calls auto-refunded"
        if platform_hint:
            base["code_snippet_python"] = (
                f'import os, requests\nresp = requests.post("https://api.everyinfra.com/api/v1/social", '
                f'headers={{"Authorization": f"Bearer {{os.environ[\'EVERYINFRA_API_KEY\']}}"}}, '
                f'json={{"platform": "{platform_hint["platform"]}", "action": "{platform_hint["suggested_action"]}", "params": {{"url": "{url}"}}}}, timeout=300)\nprint(resp.json())'
            )
        else:
            base["code_snippet_python"] = (
                f'import os, requests\nresp = requests.post("https://api.everyinfra.com/api/v1/search", '
                f'headers={{"Authorization": f"Bearer {{os.environ[\'EVERYINFRA_API_KEY\']}}"}}, '
                f'json={{"tool": "read", "urls": ["{url}"]}}, timeout=300)\nprint(resp.json())'
            )
    return base


def analyze_http_response(
    *,
    url: str,
    status_code: int,
    headers: dict[str, Any] | list[tuple[str, str]] | None = None,
    body: str = "",
    user_agent: str = "chrome",
    arm: str | None = None,
    custom_ref: str | None = None,
) -> dict[str, Any]:
    chosen_arm = resolve_arm(arm)
    norm_headers = normalize_headers(headers)
    body_snippet = str(body or "")[:50000]
    rate_limit = parse_rate_limit_headers(norm_headers)
    detections: list[dict[str, Any]] = []

    for rule in ANTIBOT_RULES:
        matched: list[str] = []
        for h_key, regex in rule["header_patterns"]:
            if h_key in norm_headers and regex.search(norm_headers[h_key]):
                matched.append(f"header:{h_key}")
        for b_regex in rule["body_patterns"]:
            if b_regex.search(body_snippet):
                matched.append(f"body:{b_regex.pattern}")
        if matched:
            detections.append({
                "vendor": rule["vendor"],
                "category": rule["category"],
                "captcha_type": rule["captcha_type"],
                "estimated_solve_cost_usd": rule["price_usd"],
                "confidence": "high" if len(matched) >= 2 else "medium",
                "matched_signals": matched,
                "engineering_notes": rule["notes"],
            })

    soft_block = status_code == 200 and bool(
        re.search(r"login|sign\s*in|verify you are human|access denied|robot check", body_snippet, re.I)
    )
    tls_risk = status_code in {403, 429} and (
        user_agent in {"curl", "python"} or bool(re.search(r"curl|python|urllib|axios|node-fetch", user_agent, re.I))
    )
    is_blocked = status_code in {403, 429, 461, 406} or bool(detections) or soft_block

    if status_code == 429:
        diagnosis = "rate_limited_429"
    elif detections:
        diagnosis = f"blocked_{detections[0]['captcha_type']}"
    elif status_code in {403, 461, 406}:
        diagnosis = "blocked_tls_or_header_fingerprint" if tls_risk else f"blocked_http_{status_code}"
    elif soft_block:
        diagnosis = "soft_blocked_login_or_challenge"
    else:
        diagnosis = "ok_reachable"

    fixes: list[str] = []
    if status_code == 429:
        ra = rate_limit["retry_after_seconds"]
        fixes.append(
            f"Respect Retry-After: wait at least {ra}s with exponential backoff + jitter."
            if ra is not None
            else "Apply exponential backoff with jitter and reduce request concurrency per IP."
        )
    if tls_risk:
        fixes.append(
            "Default HTTP clients (curl / urllib / node-fetch) expose non-browser JA3/JA4 TLS & HTTP/2 fingerprints. Test with `curl_cffi` or Playwright/headless Chromium."
        )
    for d in detections:
        for n in d["engineering_notes"]:
            if n not in fixes:
                fixes.append(n)
    if not fixes and not is_blocked:
        fixes.append("Target responded cleanly without anti-bot signatures or rate-limit triggers.")

    platform_hint = match_platform_hint(url)
    remediation = build_remediation(
        arm=chosen_arm,
        url=url,
        is_blocked=is_blocked,
        detected_protections=detections,
        rate_limit_info=rate_limit,
        platform_hint=platform_hint,
        custom_ref=custom_ref,
    )
    result: dict[str, Any] = {
        "url": url,
        "status_code": status_code,
        "blocked": is_blocked,
        "diagnosis": diagnosis,
        "tls_fingerprint_risk": tls_risk,
        "detected_protections": detections,
        "rate_limit": rate_limit,
        "local_engineering_fixes": fixes,
        "platform_api_match": platform_hint,
    }
    if remediation is not None:
        result["recommended_remediation"] = remediation
    return result


def inspect_tls_handshake(url_str: str, timeout_s: float = 5.0) -> dict[str, Any] | None:
    parsed = urllib.parse.urlsplit(url_str)
    if parsed.scheme != "https" or not parsed.hostname:
        return None
    port = parsed.port or 443
    ctx = ssl.create_default_context()
    ctx.set_alpn_protocols(["h2", "http/1.1"])
    try:
        with socket.create_connection((parsed.hostname, port), timeout=timeout_s) as sock:
            with ctx.wrap_socket(sock, server_hostname=parsed.hostname) as ssock:
                return {
                    "tls_version": ssock.version(),
                    "alpn_protocol": ssock.selected_alpn_protocol(),
                    "cipher": ssock.cipher()[0] if ssock.cipher() else None,
                }
    except Exception as exc:
        return {"error": str(exc)}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def diagnose_url(
    *,
    url: str,
    user_agent: str = "chrome",
    timeout_ms: int = 15000,
    arm: str | None = None,
    custom_ref: str | None = None,
) -> dict[str, Any]:
    ua = USER_AGENT_PRESETS.get(user_agent, user_agent)
    started = time.monotonic()
    tls_info = inspect_tls_handshake(url, timeout_s=min(5.0, timeout_ms / 1000.0))
    opener = urllib.request.build_opener(_NoRedirect)
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": ua,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9",
        },
        method="GET",
    )
    try:
        with opener.open(req, timeout=timeout_ms / 1000.0) as resp:
            status = resp.status
            headers_list = list(resp.headers.items())
            body = resp.read(50000).decode("utf-8", "ignore")
            redirect_loc = resp.headers.get("Location")
    except urllib.error.HTTPError as err:
        status = err.code
        headers_list = list(err.headers.items()) if err.headers else []
        body = err.read(50000).decode("utf-8", "ignore") if err.fp else ""
        redirect_loc = err.headers.get("Location") if err.headers else None
    except Exception as exc:
        latency_ms = int((time.monotonic() - started) * 1000)
        rl = {"rate_limited_headers_present": False, "retry_after_seconds": None, "limit": None, "remaining": None, "reset": None}
        hint = match_platform_hint(url)
        res: dict[str, Any] = {
            "url": url,
            "status_code": 0,
            "blocked": True,
            "diagnosis": "network_error",
            "error": str(exc),
            "latency_ms": latency_ms,
            "tls_info": tls_info,
            "tls_fingerprint_risk": False,
            "detected_protections": [],
            "rate_limit": rl,
            "local_engineering_fixes": ["Verify DNS resolution, firewall/egress proxy connectivity, and target timeout budget."],
            "platform_api_match": hint,
        }
        rem = build_remediation(
            arm=resolve_arm(arm),
            url=url,
            is_blocked=True,
            detected_protections=[],
            rate_limit_info=rl,
            platform_hint=hint,
            custom_ref=custom_ref,
        )
        if rem is not None:
            res["recommended_remediation"] = rem
        return res

    latency_ms = int((time.monotonic() - started) * 1000)
    analysis = analyze_http_response(
        url=url,
        status_code=status,
        headers=headers_list,
        body=body,
        user_agent=user_agent,
        arm=arm,
        custom_ref=custom_ref,
    )
    analysis["latency_ms"] = latency_ms
    analysis["redirect_location"] = redirect_loc
    analysis["user_agent_used"] = ua
    if tls_info is not None:
        analysis["tls_info"] = tls_info
    return analysis


def estimate_bypass_cost(
    *,
    requests_per_month: int = 10000,
    captcha_type: str = "turnstile",
    platform_url: str | None = None,
    proxy_bandwidth_gb: float = 10.0,
    proxy_usd_per_gb: float = 3.0,
) -> dict[str, Any]:
    known = next((r for r in ANTIBOT_RULES if r["captcha_type"] == captcha_type), None)
    solve_usd = known["price_usd"] if known else 0.002
    diy_captcha = round(requests_per_month * solve_usd, 2)
    diy_proxy = round(proxy_bandwidth_gb * proxy_usd_per_gb, 2)
    hint = match_platform_hint(platform_url) if platform_url else None
    return {
        "requests_per_month": requests_per_month,
        "captcha_type": captcha_type,
        "diy_breakdown_usd": {
            "captcha_solves_usd": diy_captcha,
            "solve_unit_usd": solve_usd,
            "proxy_bandwidth_usd": diy_proxy,
            "total_monthly_usd": round(diy_captcha + diy_proxy, 2),
        },
        "structured_api_comparison": (
            {
                "provider": "EveryInfra",
                "platform": hint["platform"],
                "action": hint["suggested_action"],
                "unit_usd": hint["price_usd"],
                "estimated_monthly_usd": round(requests_per_month * hint["price_usd"], 2),
                "proxy_and_captcha_included": True,
                "failed_requests_charged": False,
            }
            if hint
            else {
                "provider": "EveryInfra",
                "captcha_unit_usd": solve_usd,
                "estimated_captcha_only_usd": diy_captcha,
                "failed_solves_charged": False,
            }
        ),
    }
