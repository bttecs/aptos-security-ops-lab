import unittest

from src.security_ops import (
    access_action,
    normalize_severity,
    researcher_response,
    score_phishing_alert,
)


class SecurityOpsTests(unittest.TestCase):
    def test_high_risk_phishing_escalates(self):
        alert = {
            "alert_id": "PH-001",
            "indicator": "aptos-airdrop.example",
            "signals": "credential_capture;brand_impersonation;domain_lookalike",
            "target": "community",
            "reported_by": "brand_monitoring",
        }

        result = score_phishing_alert(alert)

        self.assertEqual(result["severity"], "high")
        self.assertEqual(result["recommended_action"], "escalate_to_security_lead_and_request_takedown")
        self.assertIn("credential_capture", result["reasons"])

    def test_unknown_bounty_severity_becomes_informational(self):
        self.assertEqual(normalize_severity("not-a-real-severity"), "informational")

    def test_researcher_response_for_incomplete_report(self):
        response = researcher_response("medium", duplicate=False, complete=False)
        self.assertIn("Request reproduction steps", response)

    def test_non_active_worker_access_takes_priority(self):
        action = access_action(["inactive_user", "non_active_worker_has_access"])
        self.assertEqual(action, "disable_account_immediately")


if __name__ == "__main__":
    unittest.main()
