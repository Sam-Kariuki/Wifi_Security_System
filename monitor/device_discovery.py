"""Local neighbour discovery, bounded active discovery and hostname enrichment.

Active discovery is restricted to a directly connected private IPv4
network with a maximum /24 scope. It does not accept arbitrary targets.
"""

import concurrent.futures
import ipaddress
import json
import os
import re
import subprocess
import sys

from database.database import save_device, initialize_application_database


MAC_PATTERN = (
    r"([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}|"
    r"[0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5})"
)

IP_NEIGH_PATTERN = re.compile(
    rf"^\s*(\d{{1,3}}(?:\.\d{{1,3}}){{3}})\s+.*?\blladdr\s+"
    rf"{MAC_PATTERN}\b", re.IGNORECASE
)
ARP_LINUX_PATTERN = re.compile(
    rf"\((\d{{1,3}}(?:\.\d{{1,3}}){{3}})\)\s+at\s+"
    rf"{MAC_PATTERN}\b", re.IGNORECASE
)
ARP_WINDOWS_PATTERN = re.compile(
    rf"^\s*(\d{{1,3}}(?:\.\d{{1,3}}){{3}})\s+{MAC_PATTERN}\b",
    re.IGNORECASE
)

def _valid_device(ip_address, mac_address):
    try:
        ip = ipaddress.ip_address(ip_address)
        if (
            ip.version != 4 or ip.is_multicast or ip.is_unspecified
            or ip.is_loopback or ip_address == "255.255.255.255"
        ):
            return None

        normalized_mac = mac_address.upper().replace(":", "-")
        mac_bytes = bytes.fromhex(normalized_mac.replace("-", ""))
        if len(mac_bytes) != 6 or mac_bytes[0] & 1:
            return None
        if mac_bytes == b"\x00" * 6:
            return None

        return {"ip": str(ip), "mac": normalized_mac}
    except (ValueError, TypeError):
        return None


def _parse_neighbour_output(output):
    devices = []
    for line in output.splitlines():
        if re.search(r"\b(INCOMPLETE|FAILED)\b", line, re.I):
            continue
        match = IP_NEIGH_PATTERN.search(line)
        if match:
            device = _valid_device(match.group(1), match.group(2))
            if device:
                device["hostname"] = None
                device["hostname_source"] = "unknown"
                devices.append(device)
    return devices


def _parse_arp_output(output):
    devices = []
    for line in output.splitlines():
        match = ARP_LINUX_PATTERN.search(line) or ARP_WINDOWS_PATTERN.search(line)
        if match:
            device = _valid_device(match.group(1), match.group(2))
            if device:
                device["hostname"] = None
                device["hostname_source"] = "unknown"
                devices.append(device)
    return devices


def _run_command(command, timeout=3):
    try:
        result = subprocess.run(
            command, capture_output=True, text=True,
            shell=False, timeout=timeout, check=False,
        )
        return result.stdout or "" if result.returncode == 0 else ""
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return ""


def _parse_windows_interface_output(output):
    """Parse PowerShell IPv4 interface data into eligible private networks."""
    try:
        records = json.loads(output)
    except (TypeError, ValueError):
        return []

    if isinstance(records, dict):
        records = [records]
    if not isinstance(records, list):
        return []

    networks = []
    for record in records:
        if not isinstance(record, dict):
            continue

        try:
            address = record["IPAddress"]
            prefix = int(record["PrefixLength"])
            ip = ipaddress.ip_address(address)
            network = ipaddress.ip_network(
                f"{ip}/{prefix}", strict=False
            )
        except (KeyError, ValueError, TypeError):
            continue

        if (
            ip.version == 4
            and ip.is_private
            and not ip.is_loopback
            and not ip.is_link_local
            and not ip.is_multicast
            and prefix >= 24
            and network.num_addresses <= 256
        ):
            networks.append((str(ip), network))

    return networks


def _local_private_networks():
    """Find directly connected private IPv4 networks; never use a default route."""
    if sys.platform.startswith("win"):
        powershell = (
            "Get-NetIPAddress -AddressFamily IPv4 "
            "| Where-Object { $_.AddressState -eq 'Preferred' } "
            "| Select-Object IPAddress, PrefixLength "
            "| ConvertTo-Json -Compress"
        )
        output = _run_command(
            [
                "powershell.exe", "-NoProfile", "-NonInteractive",
                "-Command", powershell,
            ],
            timeout=5,
        )
        return _parse_windows_interface_output(output)

    if not sys.platform.startswith("linux"):
        return []

    output = _run_command(["ip", "-j", "-4", "addr", "show"], timeout=3)
    try:
        interfaces = json.loads(output)
    except (TypeError, ValueError):
        return []

    networks = []
    for interface in interfaces:
        if interface.get("operstate") == "DOWN":
            continue
        for address in interface.get("addr_info", []):
            if address.get("family") != "inet":
                continue
            try:
                ip = ipaddress.ip_address(address["local"])
                prefix = int(address["prefixlen"])
                network = ipaddress.ip_network(
                    f"{ip}/{prefix}", strict=False
                )
            except (KeyError, ValueError, TypeError):
                continue

            if (
                ip.is_private and not ip.is_loopback
                and not ip.is_link_local and prefix >= 24
                and network.num_addresses <= 256
            ):
                networks.append((str(ip), network))

    return networks


def _ping_host(ip):
    if sys.platform.startswith("win"):
        command = ["ping", "-n", "1", "-w", "1000", ip]
    else:
        command = ["ping", "-c", "1", "-W", "1", ip]
    return bool(_run_command(command, timeout=2))


def _active_local_discovery():
    """Probe only hosts in directly connected private networks of /24 or smaller."""
    if os.environ.get("WIFI_SECURITY_ACTIVE_DISCOVERY", "1").strip() != "1":
        return

    networks = _local_private_networks()
    addresses = set()

    for local_ip, network in networks:
        for candidate in network.hosts():
            if str(candidate) != local_ip:
                addresses.add(str(candidate))

    if not addresses:
        return

    # Bounded concurrency; at most 254 addresses per eligible subnet.
    with concurrent.futures.ThreadPoolExecutor(max_workers=24) as pool:
        list(pool.map(_ping_host, sorted(addresses)))


def _hostname_candidates(ip):
    """Return hostname candidates with explicit source labels."""
    # Reverse DNS (PTR)
    output = _run_command(["getent", "hosts", ip], timeout=2)
    for line in output.splitlines():
        fields = line.split()
        if len(fields) >= 2:
            name = fields[1].rstrip(".")
            if name and name != ip:
                yield name, "ptr"

    # NetBIOS name lookup
    output = _run_command(["nmblookup", "-A", ip], timeout=3)
    for line in output.splitlines():
        match = re.match(r"^\s*([^\s<]+)\s+<00>\s+", line)
        if match:
            name = match.group(1).strip()
            if name and name.upper() not in {"WORKGROUP", "__MSBROWSE__"}:
                yield name, "netbios"

    # Multicast DNS lookup through Avahi, when installed.
    output = _run_command(["avahi-resolve-address", ip], timeout=3)
    for line in output.splitlines():
        fields = line.split()
        if len(fields) >= 2 and fields[0] == ip:
            yield fields[1], "mdns"


def _enrich_hostname(device):
    for hostname, source in _hostname_candidates(device["ip"]):
        normalized = hostname.strip().rstrip(".").lower()
        if normalized and len(normalized) <= 253:
            device["hostname"] = normalized
            device["hostname_source"] = source
            return device
    device["hostname"] = None
    device["hostname_source"] = "unknown"
    return device


def discover_devices(active=None):
    """
    Discover local devices using neighbour/ARP records and optional
    bounded active probing. Only records with a valid MAC are returned.

    Set WIFI_SECURITY_ACTIVE_DISCOVERY=0 to disable active probing.
    """
    if active is None:
        active = os.environ.get(
            "WIFI_SECURITY_ACTIVE_DISCOVERY", "1"
        ).strip() == "1"

    if active:
        _active_local_discovery()

    groups = []
    if sys.platform.startswith("linux"):
        groups.append(_parse_neighbour_output(
            _run_command(["ip", "neigh", "show"])
        ))
        groups.append(_parse_arp_output(
            _run_command(["arp", "-a"])
        ))
    else:
        groups.append(_parse_arp_output(
            _run_command(["arp", "-a"])
        ))

    devices = {}
    for group in groups:
        for device in group:
            key = (device["ip"], device["mac"])
            devices.setdefault(key, device)

    return [
        _enrich_hostname(device)
        for device in devices.values()
    ]


if __name__ == "__main__":
    initialize_application_database()
    devices = discover_devices()

    print("\\nDiscovered Network Devices")
    print("-" * 60)
    for number, device in enumerate(devices, start=1):
        action = save_device(
            device["ip"],
            device["mac"],
            hostname=device.get("hostname"),
            hostname_source=device.get("hostname_source", "unknown"),
        )
        print(
            f"{number}. IP: {device['ip']}  MAC: {device['mac']}  "
            f"Hostname: {device.get('hostname') or 'Unknown'}  "
            f"Source: {device.get('hostname_source', 'unknown')} [{action}]"
        )
    print("-" * 60)
    print(f"Total devices observed: {len(devices)}")
