import sqlite3
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from security.device_identity import assess_discovered_device


class MacIdentityChangeTests(unittest.TestCase):

    def setUp(self):
        self.connection = sqlite3.connect(":memory:")
        self.connection.executescript("""
            CREATE TABLE device_identities (
                identity_id TEXT PRIMARY KEY,
                device_name TEXT NOT NULL,
                status TEXT NOT NULL
            );

            CREATE TABLE device_connection_history (
                identity_id TEXT NOT NULL,
                ip_address TEXT,
                mac_address TEXT,
                hostname TEXT,
                verified_at TEXT NOT NULL
            );
        """)
        self.now = datetime.now(timezone.utc).replace(microsecond=0)

    def tearDown(self):
        try:
            self.connection.close()
        except sqlite3.ProgrammingError:
            pass

    def add_identity(self, identity_id, status="ACTIVE"):
        self.connection.execute(
            "INSERT INTO device_identities VALUES (?, ?, ?)",
            (identity_id, identity_id, status)
        )

    def add_history(
        self,
        identity_id,
        ip="192.0.2.10",
        mac="02-11-22-33-44-55",
        age_seconds=30,
    ):
        verified = (
            self.now - timedelta(seconds=age_seconds)
        ).isoformat(timespec="seconds")

        self.connection.execute("""
            INSERT INTO device_connection_history
            (identity_id, ip_address, mac_address, hostname, verified_at)
            VALUES (?, ?, ?, ?, ?)
        """, (identity_id, ip, mac, "Synthetic-Endpoint", verified))

    def assess(self, ip="192.0.2.10", mac="02-11-22-33-44-66"):
        with patch(
            "security.device_identity.get_connection",
            return_value=self.connection
        ), patch(
            "security.device_identity._now",
            return_value=self.now
        ):
            return assess_discovered_device(ip, mac, freshness_seconds=600)

    def test_same_ip_with_different_mac_is_review_indicator(self):
        self.add_identity("ID-A")
        self.add_history("ID-A")

        result = self.assess()

        self.assertEqual(result["assessment"], "POSSIBLE_MAC_CHANGE")
        self.assertEqual(result["identity_id"], "ID-A")
        self.assertEqual(result["previous_mac"], "02-11-22-33-44-55")

    def test_same_mac_matches_recent_identity(self):
        self.add_identity("ID-A")
        self.add_history("ID-A")

        result = self.assess(mac="02-11-22-33-44-55")

        self.assertEqual(result["assessment"], "RECENT_IDENTITY_MATCH")
        self.assertEqual(result["identity_id"], "ID-A")

    def test_different_ip_does_not_trigger_mac_change(self):
        self.add_identity("ID-A")
        self.add_history("ID-A", ip="192.0.2.10")

        result = self.assess(ip="192.0.2.99")

        self.assertEqual(result["assessment"], "NONE")

    def test_stale_history_does_not_trigger_mac_change(self):
        self.add_identity("ID-A")
        self.add_history("ID-A", age_seconds=900)

        result = self.assess()

        self.assertEqual(result["assessment"], "NONE")

    def test_multiple_identities_at_same_ip_are_not_attributed(self):
        self.add_identity("ID-A")
        self.add_identity("ID-B")
        self.add_history("ID-A", mac="02-11-22-33-44-55")
        self.add_history("ID-B", mac="02-11-22-33-44-77")

        result = self.assess()

        self.assertEqual(result["assessment"], "NONE")


class MacIdentityChangeDetectionTests(unittest.TestCase):

    def test_change_event_is_low_and_authorization_is_unchanged(self):
        from detection.device_detection import detect_devices

        identity_info = {
            "assessment": "POSSIBLE_MAC_CHANGE",
            "identity_id": "ID-A",
            "device_name": "Synthetic Endpoint A",
            "verified_at": "2026-12-17T07:00:00+00:00",
            "previous_mac": "02-11-22-33-44-55",
        }

        with (
            patch(
                "detection.device_detection.discover_devices",
                return_value=[{
                    "ip": "192.0.2.10",
                    "mac": "02-11-22-33-44-66",
                    "hostname": "Synthetic-Endpoint",
                }]
            ),
            patch("detection.device_detection.normalize_hostname",
                  return_value="Synthetic-Endpoint"),
            patch("detection.device_detection.get_device_archive_status",
                  return_value={"is_archived": False}),
            patch("detection.device_detection.save_device"),
            patch("detection.device_detection.update_device_status"),
            patch("detection.device_detection.assess_discovered_device",
                  return_value=identity_info),
            patch("detection.device_detection.assess_mac_identity_conflict",
                  return_value={"conflict": False, "identity_ids": []}),
            patch("detection.device_detection.is_authorized",
                  return_value=True),
            patch("detection.device_detection.security_event_exists",
                  return_value=False),
            patch("detection.device_detection.log_security_event") as logger,
            patch("detection.device_detection.analyze_mac_address",
                  return_value={
                      "vendor": "Synthetic",
                      "address_type": "Locally administered",
                      "mac_assessment": "Informational",
                  }),
        ):
            results = detect_devices()

        self.assertEqual(results[0]["identity_assessment"], "POSSIBLE_MAC_CHANGE")
        self.assertEqual(results[0]["status"], "Authorized")

        logger.assert_called_once()
        event = logger.call_args.kwargs
        self.assertEqual(
            event["event_type"],
            "Possible Endpoint Identity Change"
        )
        self.assertEqual(event["severity"], "Low")
        self.assertIn("review indicator", event["description"])
        self.assertIn("not been cryptographically verified", event["description"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
