"""Isolated tests for recent authenticated device identity correlation."""

import sqlite3
import tempfile
import unittest

from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from security import device_identity


class DeviceIdentityCorrelationTests(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory(
            prefix="wifi-identity-tests-"
        )
        self.db_path = Path(self.temp_dir.name) / "identity-test.db"

        connection = sqlite3.connect(self.db_path)
        connection.executescript("""
            CREATE TABLE device_identities (
                identity_id TEXT PRIMARY KEY,
                device_name TEXT NOT NULL,
                status TEXT NOT NULL
            );

            CREATE TABLE device_connection_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                identity_id TEXT NOT NULL,
                ip_address TEXT,
                mac_address TEXT,
                hostname TEXT,
                verified_at TEXT NOT NULL
            );
        """)
        connection.commit()
        connection.close()

        self.fixed_now = datetime(
            2026, 12, 17, 12, 0, 0, tzinfo=timezone.utc
        )

        self.connection_patch = patch.object(
            device_identity,
            "get_connection",
            side_effect=lambda: sqlite3.connect(self.db_path),
        )
        self.now_patch = patch.object(
            device_identity,
            "_now",
            return_value=self.fixed_now,
        )

        self.connection_patch.start()
        self.now_patch.start()

    def tearDown(self):
        self.connection_patch.stop()
        self.now_patch.stop()
        self.temp_dir.cleanup()

    def add_identity(
        self,
        identity_id,
        mac,
        status="ACTIVE",
        seconds_ago=60,
        ip="192.168.10.10",
    ):
        verified_at = (
            self.fixed_now - timedelta(seconds=seconds_ago)
        ).isoformat(timespec="seconds")

        connection = sqlite3.connect(self.db_path)
        connection.execute(
            """
            INSERT INTO device_identities
                (identity_id, device_name, status)
            VALUES (?, ?, ?)
            """,
            (identity_id, f"Device {identity_id}", status),
        )
        connection.execute(
            """
            INSERT INTO device_connection_history
                (identity_id, ip_address, mac_address, hostname, verified_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                identity_id,
                ip,
                mac,
                f"host-{identity_id}",
                verified_at,
            ),
        )
        connection.commit()
        connection.close()

    def test_two_active_identities_with_same_recent_mac_conflict(self):
        self.add_identity("DEV-ONE", "AA-BB-CC-00-00-01")
        self.add_identity("DEV-TWO", "AA:BB:CC:00:00:01")

        result = device_identity.assess_mac_identity_conflict(
            "aa:bb:cc:00:00:01"
        )

        self.assertTrue(result["conflict"])
        self.assertEqual(result["assessment"], "POSSIBLE_MAC_IDENTITY_CONFLICT")
        self.assertEqual(result["identity_count"], 2)
        self.assertEqual(
            set(result["identity_ids"]),
            {"DEV-ONE", "DEV-TWO"},
        )
        self.assertEqual(result["freshness_seconds"], 600)

    def test_one_active_identity_does_not_conflict(self):
        self.add_identity("DEV-ONE", "AA-BB-CC-00-00-01")

        result = device_identity.assess_mac_identity_conflict(
            "AA-BB-CC-00-00-01"
        )

        self.assertFalse(result["conflict"])
        self.assertEqual(result["identity_count"], 1)

    def test_inactive_identity_is_excluded(self):
        self.add_identity("DEV-ONE", "AA-BB-CC-00-00-01")
        self.add_identity(
            "DEV-TWO",
            "AA-BB-CC-00-00-01",
            status="SUSPENDED",
        )

        result = device_identity.assess_mac_identity_conflict(
            "AA-BB-CC-00-00-01"
        )

        self.assertFalse(result["conflict"])
        self.assertEqual(result["identity_count"], 1)

    def test_authentication_older_than_freshness_window_is_excluded(self):
        self.add_identity(
            "DEV-ONE",
            "AA-BB-CC-00-00-01",
            seconds_ago=601,
        )
        self.add_identity(
            "DEV-TWO",
            "AA-BB-CC-00-00-01",
            seconds_ago=601,
        )

        result = device_identity.assess_mac_identity_conflict(
            "AA-BB-CC-00-00-01"
        )

        self.assertFalse(result["conflict"])
        self.assertEqual(result["identity_count"], 0)

    def test_authentication_at_freshness_boundary_is_included(self):
        self.add_identity(
            "DEV-ONE",
            "AA-BB-CC-00-00-01",
            seconds_ago=600,
        )
        self.add_identity(
            "DEV-TWO",
            "AA-BB-CC-00-00-01",
            seconds_ago=600,
        )

        result = device_identity.assess_mac_identity_conflict(
            "AA-BB-CC-00-00-01"
        )

        self.assertTrue(result["conflict"])
        self.assertEqual(result["identity_count"], 2)

    def test_invalid_mac_is_rejected(self):
        with self.assertRaises(ValueError):
            device_identity.assess_mac_identity_conflict("not-a-mac")

    def test_invalid_freshness_setting_is_rejected(self):
        for value in (59, 86401, True, 1.5):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    device_identity.assess_mac_identity_conflict(
                        "AA-BB-CC-00-00-01",
                        freshness_seconds=value,
                    )

    def test_same_ip_with_changed_mac_is_review_indicator(self):
        self.add_identity(
            "DEV-ONE",
            "AA-BB-CC-00-00-01",
            ip="192.168.10.25",
        )

        result = device_identity.assess_discovered_device(
            "192.168.10.25",
            "AA-BB-CC-00-00-02",
        )

        self.assertEqual(result["assessment"], "POSSIBLE_MAC_CHANGE")
        self.assertEqual(result["identity_id"], "DEV-ONE")
        self.assertEqual(result["previous_mac"], "AA-BB-CC-00-00-01")

    def test_same_ip_with_multiple_identities_is_not_attributed(self):
        self.add_identity(
            "DEV-ONE",
            "AA-BB-CC-00-00-01",
            ip="192.168.10.25",
        )
        self.add_identity(
            "DEV-TWO",
            "AA-BB-CC-00-00-03",
            ip="192.168.10.25",
        )

        result = device_identity.assess_discovered_device(
            "192.168.10.25",
            "AA-BB-CC-00-00-02",
        )

        self.assertEqual(result["assessment"], "NONE")
        self.assertIsNone(result["identity_id"])


if __name__ == "__main__":
    unittest.main()
