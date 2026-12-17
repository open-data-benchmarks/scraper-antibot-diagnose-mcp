/**
 * Pretty ANSI terminal report formatter (respects NO_COLOR).
 */

function colorize(text, code, useColor) {
  return useColor ? `\x1b[${code}m${text}\x1b[0m` : text;
}

export function formatPrettyReport(title, data, { useColor = true } = {}) {
  const lines = [];
  const bold = (s) => colorize(s, "1", useColor);
  const cyan = (s) => colorize(s, "36", useColor);
  const green = (s) => colorize(s, "32", useColor);
  const red = (s) => colorize(s, "31", useColor);
  const yellow = (s) => colorize(s, "33", useColor);
  const dim = (s) => colorize(s, "2", useColor);

  lines.push(bold(cyan(`=== ${title} ===`)));
  if (typeof data.blocked === "boolean") {
    const badge = data.blocked ? red("[BLOCKED]") : green("[OK]");
    lines.push(`${badge} ${bold(data.url || "")}  (HTTP ${data.status_code ?? "-"}, ${data.diagnosis || ""})`);
  }
  if (data.tls_fingerprint_risk) {
    lines.push(yellow("! TLS / User-Agent mismatch risk detected (non-browser client signature)"));
  }
  if (Array.isArray(data.detected_protections) && data.detected_protections.length > 0) {
    lines.push(bold("Detected Protections:"));
    for (const p of data.detected_protections) {
      lines.push(`  - ${yellow(p.vendor)} (${p.captcha_type}, conf=${p.confidence}, ~$${p.estimated_solve_cost_usd}/solve)`);
    }
  }
  if (data.rate_limit && data.rate_limit.rate_limited_headers_present) {
    lines.push(
      `Rate-Limit: limit=${data.rate_limit.limit ?? "-"} remaining=${data.rate_limit.remaining ?? "-"} retry_after=${data.rate_limit.retry_after_seconds ?? "-"}s`
    );
  }
  if (Array.isArray(data.local_engineering_fixes) && data.local_engineering_fixes.length > 0) {
    lines.push(bold("Engineering Fixes:"));
    for (const f of data.local_engineering_fixes) {
      lines.push(`  * ${f}`);
    }
  }
  if (data.diy_breakdown_usd) {
    lines.push(
      `Monthly Cost Estimate (${data.requests_per_month} reqs): DIY ~$${data.diy_breakdown_usd.total_monthly_usd} USD vs Structured API $${data.structured_api_comparison?.estimated_monthly_usd ?? data.structured_api_comparison?.estimated_captcha_only_usd} USD`
    );
  }
  if (data.recommended_remediation) {
    const r = data.recommended_remediation;
    lines.push(bold(cyan("Recommended Remediation:")));
    lines.push(`  Provider: ${r.provider} (${r.guarantee || "USD pay-as-you-go"})`);
    lines.push(`  Signup / Docs: ${r.signup_url}`);
  }
  lines.push(dim("Tip: pass --json for machine-readable output."));
  return lines.join("\n");
}
