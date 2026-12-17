import sqlite3
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from security.device_identity import assess_mac_identity_conflict


MAC = "02-11-22-33-44-55"


class MacIdentityConflictTests(unittest.TestCase):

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
                mac_address TEXT,
                verified_at TEXT NOT NULL
            );
        """)

        self.now = datetime.now(timezone.utc).replace(microsecond=0)

    def tearDown(self):
        self.connection.close()

    def add_identity(self, identity_id, status="ACTIVE", name=None):
        self.connection.execute(
            "INSERT INTO device_identities VALUES (?, ?, ?)",
            (identity_id, name or identity_id, status)
        )

    def add_history(self, identity_id, mac=MAC, age_seconds=30):
        verified = (
            self.now - timedelta(seconds=age_seconds)
        ).isoformat(timespec="seconds")

        self.connection.execute("""
            INSERT INTO device_connection_history
            (identity_id, mac_address, verified_at)
            VALUES (?, ?, ?)
        """, (identity_id, mac, verified))

    def assess(self, mac=MAC, freshness=600):
        with patch(
            "security.device_identity.get_connection",
            return_value=self.connection
        ), patch(
            "security.device_identity._now",
            return_value=self.now
        ):
            return assess_mac_identity_conflict(mac, freshness)

    def test_two_active_identities_raise_conflict(self):
        self.add_identity("ID-A")
        self.add_identity("ID-B")
        self.add_history("ID-A")
        self.add_history("ID-B")

        result = self.assess()

        self.assertTrue(result["conflict"])
        self.assertEqual(result["identity_count"], 2)
        self.assertEqual(set(result["identity_ids"]), {"ID-A", "ID-B"})

    def test_one_identity_does_not_raise_conflict(self):
        self.add_identity("ID-A")
        self.add_history("ID-A")
        self.add_history("ID-A", age_seconds=60)

        result = self.assess()

        self.assertFalse(result["conflict"])
        self.assertEqual(result["identity_count"], 1)

    def test_stale_history_is_excluded(self):
        self.add_identity("ID-A")
        self.add_identity("ID-B")
        self.add_history("ID-A", age_seconds=900)
        self.add_history("ID-B", age_seconds=900)

        result = self.assess()

        self.assertFalse(result["conflict"])
        self.assertEqual(result["identity_count"], 0)

    def test_inactive_identity_is_excluded(self):
        self.add_identity("ID-A")
        self.add_identity("ID-B", status="SUSPENDED")
        self.add_history("ID-A")
        self.add_history("ID-B")

        result = self.assess()

        self.assertFalse(result["conflict"])
        self.assertEqual(result["identity_count"], 1)

    def test_different_macs_do_not_conflict(self):
        self.add_identity("ID-A")
        self.add_identity("ID-B")
        self.add_history("ID-A", MAC)
        self.add_history("ID-B", "02-11-22-33-44-66")

        result = self.assess()

        self.assertFalse(result["conflict"])

    def test_invalid_mac_is_rejected(self):
        with self.assertRaises(ValueError):
            self.assess("not-a-mac")

    def test_invalid_freshness_is_rejected(self):
        with self.assertRaises(ValueError):
            self.assess(freshness=30)


if __name__ == "__main__":
    unittest.main(verbosity=2)
