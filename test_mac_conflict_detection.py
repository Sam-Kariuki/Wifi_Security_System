import unittest
from unittest.mock import patch

from detection.device_detection import detect_devices

MAC = "02-11-22-33-44-55"


class MacConflictDetectionTests(unittest.TestCase):

    def run_detection(self, conflict, authorized=True):
        patches = [
            patch(
                "detection.device_detection.discover_devices",
                return_value=[{
                    "ip": "192.0.2.50",
                    "mac": MAC,
                    "hostname": "Synthetic-Test",
                    "hostname_source": "test",
                }]
            ),
            patch(
                "detection.device_detection.normalize_hostname",
                return_value="Synthetic-Test"
            ),
            patch(
                "detection.device_detection.get_device_archive_status",
                return_value={"is_archived": False}
            ),
            patch("detection.device_detection.save_device"),
            patch("detection.device_detection.update_device_status"),
            patch(
                "detection.device_detection.assess_discovered_device",
                return_value={
                    "assessment": "RECENT_IDENTITY_MATCH",
                    "identity_id": "ID-A",
                    "device_name": "Synthetic Endpoint A",
                    "verified_at": "2026-12-17T07:00:00+00:00",
                }
            ),
            patch(
                "detection.device_detection.assess_mac_identity_conflict",
                return_value={
                    "conflict": conflict,
                    "identity_ids": ["ID-A", "ID-B"] if conflict else [],
                }
            ),
            patch(
                "detection.device_detection.is_authorized",
                return_value=authorized
            ),
            patch(
                "detection.device_detection.security_event_exists",
                return_value=False
            ),
            patch("detection.device_detection.log_security_event"),
            patch(
                "detection.device_detection.analyze_mac_address",
                return_value={
                    "vendor": "Synthetic",
                    "address_type": "Locally administered",
                    "mac_assessment": "Informational",
                }
            ),
        ]

        entered = []
        started = []

        try:
            for item in patches:
                entered.append(item)
                started.append(item.start())

            results = detect_devices()
            logger = started[9]
            return results, logger

        finally:
            for item in reversed(entered):
                item.stop()

    def test_conflict_is_logged_without_changing_authorization(self):
        results, logger = self.run_detection(True)

        self.assertEqual(len(results), 1)
        device = results[0]

        self.assertTrue(device["mac_identity_conflict"])
        self.assertEqual(
            set(device["conflicting_identity_ids"]),
            {"ID-A", "ID-B"}
        )
        self.assertEqual(device["status"], "Authorized")

        logger.assert_called_once()
        kwargs = logger.call_args.kwargs

        self.assertEqual(
            kwargs["event_type"],
            "Possible MAC Identity Conflict"
        )
        self.assertEqual(kwargs["severity"], "High")
        self.assertIn("ID-A", kwargs["description"])
        self.assertIn("ID-B", kwargs["description"])
        self.assertIn("not proof of MAC spoofing", kwargs["description"])

    def test_no_conflict_does_not_create_conflict_event(self):
        results, logger = self.run_detection(False)

        self.assertFalse(results[0]["mac_identity_conflict"])
        self.assertEqual(results[0]["status"], "Authorized")
        logger.assert_not_called()


    def test_locally_administered_unauthorized_mac_is_not_spoofing_event(self):
        results, logger = self.run_detection(False, authorized=False)

        self.assertEqual(
            results[0]["status"], "Potentially Unauthorized"
        )
        self.assertFalse(results[0]["mac_identity_conflict"])

        logger.assert_called_once()
        event = logger.call_args.kwargs

        self.assertEqual(event["event_type"], "Unauthorized Device")
        self.assertEqual(event["severity"], "Low")
        self.assertNotIn("spoofing", event["event_type"].lower())


if __name__ == "__main__":
    unittest.main(verbosity=2)
