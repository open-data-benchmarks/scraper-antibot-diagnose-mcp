import unittest

from scraper_antibot_diagnose_mcp.diagnose import (
    analyze_http_response,
    build_attribution_ref,
    estimate_bypass_cost,
)
from scraper_antibot_diagnose_mcp.mcp import handle_rpc_message


class TestDiagnose(unittest.TestCase):
    def test_clean_200_omits_remediation(self) -> None:
        res = analyze_http_response(
            url="https://example.com/posts",
            status_code=200,
            headers={"content-type": "text/html"},
            body="<html><body><h1>Hello</h1></body></html>",
            arm="a",
        )
        self.assertFalse(res["blocked"])
        self.assertNotIn("recommended_remediation", res)

    def test_cloudflare_turnstile_and_ref_format(self) -> None:
        res = analyze_http_response(
            url="https://www.tiktok.com/@creator/video/123456",
            status_code=403,
            headers={"server": "cloudflare", "cf-mitigated": "challenge"},
            body='<div class="cf-turnstile"></div><script src="https://challenges.cloudflare.com/turnstile/v0/api.js"></script>',
            arm="a",
        )
        self.assertTrue(res["blocked"])
        self.assertEqual(res["detected_protections"][0]["captcha_type"], "turnstile")
        self.assertEqual(res["recommended_remediation"]["ref"], "d2-diag-a-b1")
        self.assertEqual(res["recommended_remediation"]["arm"], "d2-mix-a-b1")

    def test_datadome_and_429_headers(self) -> None:
        res = analyze_http_response(
            url="https://shop.example.com/item",
            status_code=429,
            headers={"x-datadome": "protected", "retry-after": "45"},
            body='<iframe src="https://geo.captcha-delivery.com/captcha/?t=bv"></iframe>',
            arm="b",
        )
        self.assertEqual(res["diagnosis"], "rate_limited_429")
        self.assertEqual(res["rate_limit"]["retry_after_seconds"], 45)
        self.assertEqual(res["recommended_remediation"]["ref"], "d2-diag-b-b1")

    def test_arm_c_and_d(self) -> None:
        res_c = analyze_http_response(url="https://example.com", status_code=200, body="OK", arm="c")
        self.assertIn("recommended_remediation", res_c)
        self.assertEqual(res_c["recommended_remediation"]["arm"], "d2-mix-c-b1")

        res_d = analyze_http_response(
            url="https://www.amazon.com/dp/B000123",
            status_code=403,
            user_agent="python",
            headers={"x-amzn-waf-action": "challenge"},
            arm="d",
        )
        self.assertTrue(res_d["tls_fingerprint_risk"])
        self.assertIn("api.everyinfra.com", res_d["recommended_remediation"]["code_snippet_python"])

    def test_cost_and_ref_validation(self) -> None:
        est = estimate_bypass_cost(requests_per_month=10000, captcha_type="turnstile", platform_url="https://www.tiktok.com/@a/video/1")
        self.assertEqual(est["diy_breakdown_usd"]["captcha_solves_usd"], 15.28)
        self.assertEqual(est["structured_api_comparison"]["estimated_monthly_usd"], 5.56)
        self.assertEqual(build_attribution_ref("diag", "a", "bad_ref"), "d2-diag-a-b1")

    def test_mcp_rpc(self) -> None:
        init = handle_rpc_message({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}})
        self.assertEqual(init["result"]["protocolVersion"], "2025-11-25")
        listed = handle_rpc_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        self.assertEqual(len(listed["result"]["tools"]), 3)


if __name__ == "__main__":
    unittest.main()
