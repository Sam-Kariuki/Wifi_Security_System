"""Cross-platform tests for offline MAC address and OUI analysis."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from monitor import mac_analysis


class MacAnalysisTests(unittest.TestCase):

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(
            prefix="wifi-oui-tests-"
        )
        self.root = Path(self.temporary.name)
        self.bundled = self.root / "bundled" / "oui.csv"
        self.system = self.root / "system" / "oui.csv"

        self.bundled.parent.mkdir()
        self.system.parent.mkdir()

        self.bundled.write_text(
            "Registry,Assignment,Organization Name,Organization Address\n"
            'MA-L,10E992,"Bundled Test Vendor","Test Address"\n',
            encoding="utf-8",
        )
        self.system.write_text(
            "Registry,Assignment,Organization Name,Organization Address\n"
            'MA-L,10E992,"System Fallback Vendor","Test Address"\n',
            encoding="utf-8",
        )

        self.bundle_patch = patch.object(
            mac_analysis, "OUI_FILE", self.bundled
        )
        self.system_patch = patch.object(
            mac_analysis, "SYSTEM_OUI_FILE", self.system
        )

        self.bundle_patch.start()
        self.system_patch.start()
        mac_analysis.load_oui_registry.cache_clear()

    def tearDown(self):
        mac_analysis.load_oui_registry.cache_clear()
        self.bundle_patch.stop()
        self.system_patch.stop()
        self.temporary.cleanup()

    def test_bundled_registry_is_preferred(self):
        registry = mac_analysis.load_oui_registry()
        self.assertEqual(
            registry["10E992"], "Bundled Test Vendor"
        )

    def test_system_registry_is_used_when_bundle_missing(self):
        self.bundled.unlink()
        mac_analysis.load_oui_registry.cache_clear()

        registry = mac_analysis.load_oui_registry()
        self.assertEqual(
            registry["10E992"], "System Fallback Vendor"
        )

    def test_empty_registry_when_both_sources_missing(self):
        self.bundled.unlink()
        self.system.unlink()
        mac_analysis.load_oui_registry.cache_clear()

        self.assertEqual(mac_analysis.load_oui_registry(), {})

    def test_global_mac_returns_vendor_from_bundled_registry(self):
        result = mac_analysis.analyze_mac_address("10:E9:92:00:00:01")

        self.assertEqual(result["normalized_mac"], "10E992000001")
        self.assertEqual(result["vendor"], "Bundled Test Vendor")
        self.assertEqual(
            result["address_type"], "Universally administered"
        )
        self.assertFalse(result["locally_administered"])
        self.assertFalse(result["multicast"])

    def test_locally_administered_mac_does_not_use_vendor_lookup(self):
        result = mac_analysis.analyze_mac_address("02:00:00:00:00:01")

        self.assertEqual(
            result["vendor"],
            "Unavailable (locally administered address)",
        )
        self.assertEqual(result["address_type"], "Locally administered")
        self.assertTrue(result["locally_administered"])
        self.assertFalse(result["multicast"])

    def test_multicast_mac_is_not_classified_as_endpoint_vendor(self):
        result = mac_analysis.analyze_mac_address("01:00:5E:00:00:01")

        self.assertEqual(
            result["vendor"], "Not applicable (multicast address)"
        )
        self.assertEqual(result["address_type"], "Multicast")
        self.assertTrue(result["multicast"])

    def test_unknown_global_oui_returns_unknown_vendor(self):
        self.bundled.write_text(
            "Registry,Assignment,Organization Name,Organization Address\n",
            encoding="utf-8",
        )
        mac_analysis.load_oui_registry.cache_clear()

        result = mac_analysis.analyze_mac_address("10:AA:BB:00:00:01")

        self.assertEqual(
            result["vendor"],
            "Unknown (OUI not found in local registry)",
        )

    def test_invalid_mac_address_is_rejected(self):
        with self.assertRaises(ValueError):
            mac_analysis.analyze_mac_address("not-a-mac")


if __name__ == "__main__":
    unittest.main()
