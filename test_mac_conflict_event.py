import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from security.event_logger import (
    log_security_event,
    security_event_exists,
)
from security.evidence_chain import verify_chain
from security.event_severity import normalize_event_severity


MAC = "02-11-22-33-44-55"
EVENT = "Possible MAC Identity Conflict"


class MacConflictEventTests(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "event_test.db"

        connection = sqlite3.connect(self.db_path)
        connection.execute("""
            CREATE TABLE security_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_type TEXT NOT NULL,
                ip_address TEXT,
                mac_address TEXT,
                timestamp TEXT NOT NULL,
                severity TEXT NOT NULL,
                description TEXT,
                status TEXT NOT NULL DEFAULT 'Open'
            )
        """)
        connection.commit()
        connection.close()

    def tearDown(self):
        self.temp_dir.cleanup()

    def get_connection(self):
        return sqlite3.connect(self.db_path)

    def test_conflict_event_is_forced_to_high_severity(self):
        self.assertEqual(
            normalize_event_severity(EVENT, "Low", MAC),
            "High"
        )

    def test_event_and_evidence_chain_are_recorded(self):
        description = (
            "Synthetic conflict involving identity IDs ID-A and ID-B. "
            "This is an investigation indicator, not proof of spoofing."
        )

        with patch(
            "security.event_logger.get_connection",
            side_effect=self.get_connection
        ):
            log_security_event(
                EVENT,
                "192.0.2.50",
                MAC,
                "High",
                description
            )

        connection = self.get_connection()
        try:
            row = connection.execute("""
                SELECT event_type, mac_address, severity, description, status
                FROM security_events
                WHERE event_type = ?
            """, (EVENT,)).fetchone()

            self.assertIsNotNone(row)
            self.assertEqual(row[0], EVENT)
            self.assertEqual(row[1], MAC)
            self.assertEqual(row[2], "High")
            self.assertIn("ID-A", row[3])
            self.assertIn("ID-B", row[3])
            self.assertIn("not proof of spoofing", row[3])

            chain = verify_chain(connection)
            self.assertTrue(chain["valid"], chain["error"])
            self.assertEqual(chain["checked"], 1)

        finally:
            connection.close()

    def test_open_event_is_detected_for_deduplication(self):
        with patch(
            "security.event_logger.get_connection",
            side_effect=self.get_connection
        ):
            log_security_event(
                EVENT,
                "192.0.2.50",
                MAC,
                "High",
                "Synthetic duplicate-detection test."
            )

            self.assertTrue(security_event_exists(MAC, EVENT))

    def test_resolved_event_does_not_count_as_open_duplicate(self):
        with patch(
            "security.event_logger.get_connection",
            side_effect=self.get_connection
        ):
            log_security_event(
                EVENT,
                "192.0.2.50",
                MAC,
                "High",
                "Synthetic resolved-event test."
            )

            connection = self.get_connection()
            connection.execute("""
                UPDATE security_events
                SET status = 'Resolved'
                WHERE event_type = ?
            """, (EVENT,))
            connection.commit()
            connection.close()

            self.assertFalse(security_event_exists(MAC, EVENT))


if __name__ == "__main__":
    unittest.main(verbosity=2)
