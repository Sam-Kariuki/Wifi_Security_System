import unittest
import ipaddress

from monitor.device_discovery import _parse_windows_interface_output


class WindowsInterfaceParsingTests(unittest.TestCase):

    def test_private_lan_interface_is_accepted(self):
        result = _parse_windows_interface_output(
            '[{"IPAddress":"192.168.1.20","PrefixLength":24}]'
        )
        self.assertEqual(len(result), 1)
        local_ip, network = result[0]
        self.assertEqual(local_ip, "192.168.1.20")
        self.assertEqual(str(network), "192.168.1.0/24")

    def test_single_json_object_is_accepted(self):
        result = _parse_windows_interface_output(
            '{"IPAddress":"10.0.0.15","PrefixLength":24}'
        )
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0][0], "10.0.0.15")

    def test_network_broader_than_slash_24_is_rejected(self):
        result = _parse_windows_interface_output(
            '[{"IPAddress":"10.0.0.15","PrefixLength":23}]'
        )
        self.assertEqual(result, [])

    def test_public_and_link_local_addresses_are_rejected(self):
        result = _parse_windows_interface_output(
            '['
            '{"IPAddress":"8.8.8.8","PrefixLength":24},'
            '{"IPAddress":"169.254.1.5","PrefixLength":24}'
            ']'
        )
        self.assertEqual(result, [])

    def test_invalid_json_and_invalid_records_are_rejected(self):
        self.assertEqual(_parse_windows_interface_output("invalid"), [])
        self.assertEqual(
            _parse_windows_interface_output(
                '[{"IPAddress":"not-an-ip","PrefixLength":24}]'
            ),
            [],
        )

    def test_multiple_eligible_interfaces_are_supported(self):
        result = _parse_windows_interface_output(
            '['
            '{"IPAddress":"192.168.1.20","PrefixLength":24},'
            '{"IPAddress":"10.0.0.15","PrefixLength":24}'
            ']'
        )
        self.assertEqual(len(result), 2)


if __name__ == "__main__":
    unittest.main()
