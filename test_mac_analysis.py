import unittest
from unittest.mock import patch

from monitor.mac_analysis import analyze_mac_address, normalize_mac
from security.event_severity import (
    detection_severity,
    is_locally_administered_mac,
    normalize_event_severity,
    severity_explanation,
)


class MacAnalysisTests(unittest.TestCase):

    def test_locally_administered_address_is_identified(self):
        result = analyze_mac_address("02-00-00-00-00-01")

        self.assertTrue(result["locally_administered"])
        self.assertFalse(result["multicast"])
        self.assertEqual(result["address_type"], "Locally administered")
        self.assertIn("does not prove MAC spoofing", result["mac_assessment"])

    def test_global_address_is_not_locally_administered(self):
        with patch(
            "monitor.mac_analysis.load_oui_registry",
            return_value={"001122": "Synthetic Vendor"},
        ):
            result = analyze_mac_address("00-11-22-33-44-55")

        self.assertFalse(result["locally_administered"])
        self.assertEqual(
            result["address_type"], "Universally administered"
        )
        self.assertEqual(result["vendor"], "Synthetic Vendor")

    def test_multicast_address_is_not_classified_as_endpoint_vendor(self):
        result = analyze_mac_address("01-00-5E-00-00-01")

        self.assertTrue(result["multicast"])
        self.assertEqual(result["address_type"], "Multicast")
        self.assertIn("Not applicable", result["vendor"])

    def test_mac_normalization_accepts_common_formats(self):
        self.assertEqual(
            normalize_mac("02:00:00:00:00:01"),
            "020000000001",
        )
        self.assertEqual(
            normalize_mac("02-00-00-00-00-01"),
            "020000000001",
        )

    def test_invalid_mac_is_rejected(self):
        with self.assertRaises(ValueError):
            analyze_mac_address("not-a-mac")


class MacSeverityPolicyTests(unittest.TestCase):

    MAC = "02-00-00-00-00-01"

    def test_locally_administered_bit_is_detected(self):
        self.assertTrue(is_locally_administered_mac(self.MAC))
        self.assertFalse(is_locally_administered_mac("00-11-22-33-44-55"))

    def test_unauthorized_locally_administered_mac_is_low_severity(self):
        self.assertEqual(
            detection_severity("Unauthorized Device", self.MAC),
            "Low",
        )

    def test_unauthorized_global_mac_is_medium_severity(self):
        self.assertEqual(
            detection_severity(
                "Unauthorized Device",
                "00-11-22-33-44-55",
            ),
            "Medium",
        )

    def test_severity_normalization_preserves_policy(self):
        self.assertEqual(
            normalize_event_severity(
                "Unauthorized Device", "High", self.MAC
            ),
            "Low",
        )

    def test_explanation_does_not_claim_malicious_activity(self):
        explanation = severity_explanation(
            "Unauthorized Device", "Low", self.MAC
        )

        self.assertIn("privacy randomization", explanation)
        self.assertIn("not evidence of malicious activity", explanation)


if __name__ == "__main__":
    unittest.main(verbosity=2)
