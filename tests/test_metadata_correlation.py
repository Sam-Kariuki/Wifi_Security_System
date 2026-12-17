import unittest

from security.metadata_correlation import analyze_metadata_correlations


class MetadataCorrelationTests(unittest.TestCase):

    def observation(
        self, row_id, ip, mac, hostname, timestamp, source="ptr"
    ):
        return (row_id, ip, mac, hostname, timestamp, source)

    def authentication(
        self, identity, name, ip, mac, hostname, timestamp,
        status="ACTIVE"
    ):
        return (identity, name, ip, mac, hostname, timestamp, status)

    def test_same_mac_different_ips_is_reported(self):
        rows = [
            self.observation(1, "192.168.1.10", "AA:BB:CC:DD:EE:01",
                             "tablet", "2026-12-01T10:00:00Z"),
            self.observation(2, "192.168.1.11", "AA:BB:CC:DD:EE:01",
                             "tablet", "2026-12-01T11:00:00Z"),
        ]
        result = analyze_metadata_correlations(
            "AA:BB:CC:DD:EE:01", rows
        )
        self.assertIn(
            "mac_ip_variation",
            [item["kind"] for item in result["findings"]]
        )

    def test_same_mac_different_hostnames_is_reported(self):
        rows = [
            self.observation(1, "192.168.1.10", "AA:BB:CC:DD:EE:01",
                             "tablet-a", "2026-12-01T10:00:00Z"),
            self.observation(2, "192.168.1.10", "AA:BB:CC:DD:EE:01",
                             "tablet-b", "2026-12-01T11:00:00Z", "netbios"),
        ]
        result = analyze_metadata_correlations(
            "AA:BB:CC:DD:EE:01", rows
        )
        self.assertIn(
            "mac_hostname_variation",
            [item["kind"] for item in result["findings"]]
        )

    def test_same_ip_different_macs_is_reported(self):
        target = self.observation(
            1, "192.168.1.10", "AA:BB:CC:DD:EE:01",
            "tablet-a", "2026-12-01T10:00:00Z"
        )
        related = self.observation(
            2, "192.168.1.10", "AA:BB:CC:DD:EE:02",
            "tablet-b", "2026-12-01T11:00:00Z"
        )
        result = analyze_metadata_correlations(
            "AA:BB:CC:DD:EE:01", [target], [related]
        )
        self.assertIn(
            "ip_mac_variation",
            [item["kind"] for item in result["findings"]]
        )

    def test_same_hostname_different_macs_is_reported(self):
        target = self.observation(
            1, "192.168.1.10", "AA:BB:CC:DD:EE:01",
            "shared-name", "2026-12-01T10:00:00Z"
        )
        related = self.observation(
            2, "192.168.1.11", "AA:BB:CC:DD:EE:02",
            "shared-name", "2026-12-01T11:00:00Z", "mdns"
        )
        result = analyze_metadata_correlations(
            "AA:BB:CC:DD:EE:01", [target], [related]
        )
        self.assertIn(
            "hostname_mac_variation",
            [item["kind"] for item in result["findings"]]
        )

    def test_authenticated_metadata_difference_is_reported(self):
        observed = self.observation(
            1, "192.168.1.10", "AA:BB:CC:DD:EE:01",
            "discovered-name", "2026-12-01T10:00:00Z", "ptr"
        )
        authenticated = self.authentication(
            "identity-1", "School Tablet", "192.168.1.10",
            "AA:BB:CC:DD:EE:01", "endpoint-name",
            "2026-12-01T09:59:00Z"
        )
        result = analyze_metadata_correlations(
            "AA:BB:CC:DD:EE:01", [observed],
            authenticated_history=[authenticated]
        )
        finding = next(
            item for item in result["findings"]
            if item["kind"] == "authenticated_metadata_difference"
        )
        self.assertIn("hostname", finding["explanation"])
        self.assertEqual(len(finding["records"]), 2)
        self.assertEqual(
            finding["records"][0]["metadata_source"],
            "Network discovery"
        )
        self.assertEqual(
            finding["records"][1]["metadata_source"],
            "Successful Ed25519 authentication"
        )

    def test_inactive_identity_is_not_compared(self):
        observed = self.observation(
            1, "192.168.1.10", "AA:BB:CC:DD:EE:01",
            "network-name", "2026-12-01T10:00:00Z"
        )
        authenticated = self.authentication(
            "identity-1", "School Tablet", "192.168.1.10",
            "AA:BB:CC:DD:EE:01", "endpoint-name",
            "2026-12-01T09:59:00Z", "SUSPENDED"
        )
        result = analyze_metadata_correlations(
            "AA:BB:CC:DD:EE:01", [observed],
            authenticated_history=[authenticated]
        )
        self.assertNotIn(
            "authenticated_metadata_difference",
            [item["kind"] for item in result["findings"]]
        )

    def test_missing_hostnames_do_not_create_hostname_finding(self):
        rows = [
            self.observation(1, "192.168.1.10", "AA:BB:CC:DD:EE:01",
                             None, "2026-12-01T10:00:00Z"),
            self.observation(2, "192.168.1.11", "AA:BB:CC:DD:EE:01",
                             None, "2026-12-01T11:00:00Z"),
        ]
        result = analyze_metadata_correlations(
            "AA:BB:CC:DD:EE:01", rows
        )
        self.assertNotIn(
            "mac_hostname_variation",
            [item["kind"] for item in result["findings"]]
        )

    def test_unrelated_device_observations_are_ignored(self):
        rows = [
            self.observation(1, "192.168.1.10", "AA:BB:CC:DD:EE:01",
                             "tablet", "2026-12-01T10:00:00Z"),
            self.observation(2, "192.168.1.11", "AA:BB:CC:DD:EE:99",
                             "other", "2026-12-01T11:00:00Z"),
        ]
        result = analyze_metadata_correlations(
            "AA:BB:CC:DD:EE:01", rows
        )
        self.assertEqual(result["finding_count"], 0)

    def test_result_is_read_only_and_has_scope_note(self):
        result = analyze_metadata_correlations(
            "AA:BB:CC:DD:EE:01", []
        )
        self.assertEqual(result["finding_count"], 0)
        self.assertIn("do not change", result["scope_note"])


if __name__ == "__main__":
    unittest.main()
