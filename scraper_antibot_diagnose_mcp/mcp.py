"""Lightweight stdio MCP JSON-RPC 2.0 server (zero external dependencies)."""
from __future__ import annotations

import json
import sys
from typing import Any

from .diagnose import analyze_http_response, diagnose_url, estimate_bypass_cost

SERVER_INFO = {"name": "scraper-antibot-diagnose-mcp", "version": "0.2.0"}
SUPPORTED_VERSIONS = {"2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"}

TOOLS = [
    {
        "name": "diagnose_url",
        "description": "Probe a target URL to detect 403/429 blocks, Cloudflare/DataDome/PerimeterX/Akamai/AWS WAF/Imperva/Kasada/CAPTCHA challenges, rate-limit headers, and TLS/User-Agent mismatch risks.",
        "annotations": {"title": "Diagnose Blocked URL", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": True},
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "Target URL to inspect."},
                "user_agent": {"type": "string", "default": "chrome"},
                "timeout_ms": {"type": "integer", "default": 15000},
                "remediation_arm": {"type": "string", "enum": ["a", "b", "c", "d"]},
            },
            "required": ["url"],
        },
    },
    {
        "name": "analyze_http_response",
        "description": "Analyze an existing HTTP status code, response headers, and HTML/JSON body snippet offline without sending network traffic.",
        "annotations": {"title": "Analyze HTTP Response Offline", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string"},
                "status_code": {"type": "integer"},
                "headers": {"type": "object"},
                "body": {"type": "string"},
                "user_agent": {"type": "string", "default": "chrome"},
                "remediation_arm": {"type": "string", "enum": ["a", "b", "c", "d"]},
            },
            "required": ["url", "status_code"],
        },
    },
    {
        "name": "estimate_bypass_cost",
        "description": "Estimate monthly USD cost for CAPTCHA solving + proxy bandwidth vs direct structured data API calls.",
        "annotations": {"title": "Estimate Anti-Bot Bypass Cost (USD)", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        "inputSchema": {
            "type": "object",
            "properties": {
                "requests_per_month": {"type": "integer", "default": 10000},
                "captcha_type": {"type": "string", "default": "turnstile"},
                "platform_url": {"type": "string"},
                "proxy_bandwidth_gb": {"type": "number", "default": 10},
                "proxy_usd_per_gb": {"type": "number", "default": 3.0},
            },
        },
    },
]


def _call_tool(name: str, args: dict[str, Any]) -> dict[str, Any]:
    if name == "diagnose_url":
        return diagnose_url(
            url=args["url"],
            user_agent=args.get("user_agent", "chrome"),
            timeout_ms=int(args.get("timeout_ms", 15000)),
            arm=args.get("remediation_arm"),
        )
    if name == "analyze_http_response":
        return analyze_http_response(
            url=args["url"],
            status_code=int(args["status_code"]),
            headers=args.get("headers"),
            body=args.get("body", ""),
            user_agent=args.get("user_agent", "chrome"),
            arm=args.get("remediation_arm"),
        )
    if name == "estimate_bypass_cost":
        return estimate_bypass_cost(
            requests_per_month=int(args.get("requests_per_month", 10000)),
            captcha_type=args.get("captcha_type", "turnstile"),
            platform_url=args.get("platform_url"),
            proxy_bandwidth_gb=float(args.get("proxy_bandwidth_gb", 10.0)),
            proxy_usd_per_gb=float(args.get("proxy_usd_per_gb", 3.0)),
        )
    raise ValueError(f"Unknown tool: {name}")


def handle_rpc_message(msg: Any) -> dict[str, Any] | None:
    if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
        return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}}
    req_id = msg.get("id")
    method = msg.get("method")
    params = msg.get("params") or {}
    if method == "notifications/initialized" or req_id is None:
        return None
    if method == "initialize":
        req_ver = params.get("protocolVersion")
        ver = req_ver if req_ver in SUPPORTED_VERSIONS else "2025-11-25"
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {"protocolVersion": ver, "capabilities": {"tools": {}}, "serverInfo": SERVER_INFO},
        }
    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
    if method == "tools/call":
        try:
            data = _call_tool(params.get("name", ""), params.get("arguments") or {})
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(data, indent=2)}],
                    "structuredContent": data,
                    "isError": False,
                },
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"content": [{"type": "text", "text": str(exc)}], "isError": True},
            }
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}


def start_mcp_stdio_server() -> None:
    for line in sys.stdin:
        stripped = line.strip()
        if not stripped:
            continue
        try:
            parsed = json.loads(stripped)
        except Exception:
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}) + "\n")
            sys.stdout.flush()
            continue
        reply = handle_rpc_message(parsed)
        if reply is not None:
            sys.stdout.write(json.dumps(reply) + "\n")
            sys.stdout.flush()
