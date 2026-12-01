"""Passive discovery of devices in the local neighbour/ARP tables."""

import ipaddress
import re
import subprocess
import sys

from database.database import save_device, create_database


MAC_PATTERN = r"([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}|[0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5})"

IP_NEIGH_PATTERN = re.compile(
    rf"^\s*(\d{{1,3}}(?:\.\d{{1,3}}){{3}})\s+.*?\blladdr\s+{MAC_PATTERN}\b",
    re.IGNORECASE
)

ARP_LINUX_PATTERN = re.compile(
    rf"\((\d{{1,3}}(?:\.\d{{1,3}}){{3}})\)\s+at\s+{MAC_PATTERN}\b",
    re.IGNORECASE
)

ARP_WINDOWS_PATTERN = re.compile(
    rf"^\s*(\d{{1,3}}(?:\.\d{{1,3}}){{3}})\s+{MAC_PATTERN}\b",
    re.IGNORECASE
)


def _valid_device(ip_address, mac_address):
    """Validate and normalize an IPv4 address and unicast MAC address."""
    try:
        ip = ipaddress.ip_address(ip_address)

        if ip.version != 4 or ip.is_multicast or ip.is_unspecified:
            return None

        if ip.is_loopback or ip_address == "255.255.255.255":
            return None

        normalized_mac = mac_address.upper().replace(":", "-")
        mac_bytes = bytes.fromhex(normalized_mac.replace("-", ""))

        if len(mac_bytes) != 6:
            return None

        # Exclude multicast, broadcast and all-zero hardware addresses.
        if mac_bytes[0] & 1:
            return None

        if mac_bytes == b"\x00" * 6:
            return None

        return {
            "ip": str(ip),
            "mac": normalized_mac,
        }

    except (ValueError, TypeError):
        return None


def _parse_neighbour_output(output):
    devices = []

    for line in output.splitlines():
        if re.search(r"\b(INCOMPLETE|FAILED)\b", line, re.IGNORECASE):
            continue

        match = IP_NEIGH_PATTERN.search(line)
        if not match:
            continue

        device = _valid_device(match.group(1), match.group(2))
        if device:
            devices.append(device)

    return devices


def _parse_arp_output(output):
    devices = []

    for line in output.splitlines():
        match = (
            ARP_LINUX_PATTERN.search(line)
            or ARP_WINDOWS_PATTERN.search(line)
        )

        if not match:
            continue

        device = _valid_device(match.group(1), match.group(2))
        if device:
            devices.append(device)

    return devices


def _run_command(command):
    """Run a local read-only system command without invoking a shell."""
    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            shell=False,
            timeout=5,
            check=False,
        )

        if result.returncode != 0:
            return ""

        return result.stdout or ""

    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return ""


def discover_devices():
    """
    Return devices currently present in the local neighbour/ARP tables.

    This is passive discovery. It does not guarantee a complete inventory
    of all devices connected to the network.
    """
    devices = []
    seen = set()

    if sys.platform.startswith("linux"):
        outputs = [
            _parse_neighbour_output(
                _run_command(["ip", "neigh", "show"])
            ),
            _parse_arp_output(
                _run_command(["arp", "-a"])
            ),
        ]
    else:
        outputs = [
            _parse_arp_output(
                _run_command(["arp", "-a"])
            )
        ]

    for group in outputs:
        for device in group:
            key = (device["ip"], device["mac"])

            if key not in seen:
                seen.add(key)
                devices.append(device)

    return devices


if __name__ == "__main__":
    create_database()

    devices = discover_devices()

    print("\nDiscovered Network Devices")
    print("-" * 50)

    if not devices:
        print("No network neighbours found.")

    else:
        for number, device in enumerate(devices, start=1):
            action = save_device(device["ip"], device["mac"])

            print(
                f"{number}. "
                f"IP: {device['ip']}   "
                f"MAC: {device['mac']}   "
                f"[{action}]"
            )

    print("-" * 50)
    print(f"Total potential devices: {len(devices)}")
