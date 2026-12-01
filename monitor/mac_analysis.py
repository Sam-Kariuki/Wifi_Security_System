"""Offline MAC address classification and IEEE vendor lookup."""

import csv
from functools import lru_cache
from pathlib import Path


OUI_FILE = Path("/usr/share/ieee-data/oui.csv")


def normalize_mac(mac_address):
    """Return a normalized 12-hex-character MAC address."""
    value = str(mac_address).strip().upper()
    value = value.replace("-", "").replace(":", "").replace(".", "")

    if len(value) != 12 or any(c not in "0123456789ABCDEF" for c in value):
        raise ValueError("Invalid MAC address.")

    return value


@lru_cache(maxsize=1)
def load_oui_registry():
    """Load the local IEEE MA-L registry without network access."""
    registry = {}

    if not OUI_FILE.is_file():
        return registry

    with OUI_FILE.open("r", encoding="utf-8-sig", newline="") as handle:
        for row in csv.DictReader(handle):
            assignment = (row.get("Assignment") or "").strip().upper()
            organization = (row.get("Organization Name") or "").strip()

            if len(assignment) == 6 and organization:
                registry[assignment] = organization

    return registry


def analyze_mac_address(mac_address):
    """Classify address bits and return a cautious vendor assessment."""
    normalized = normalize_mac(mac_address)
    first_octet = int(normalized[:2], 16)

    is_multicast = bool(first_octet & 0x01)
    locally_administered = bool(first_octet & 0x02)

    if is_multicast:
        vendor = "Not applicable (multicast address)"
        assessment = "Multicast address; not classified as an endpoint vendor."
        address_type = "Multicast"
    elif locally_administered:
        vendor = "Unavailable (locally administered address)"
        assessment = (
            "Possible randomization or local assignment. "
            "This alone does not prove MAC spoofing."
        )
        address_type = "Locally administered"
    else:
        vendor = load_oui_registry().get(
            normalized[:6],
            "Unknown (OUI not found in local registry)"
        )
        assessment = (
            "Globally administered address format. "
            "Vendor lookup is an OUI-based indication, not device authentication."
        )
        address_type = "Universally administered"

    return {
        "normalized_mac": normalized,
        "vendor": vendor,
        "address_type": address_type,
        "locally_administered": locally_administered,
        "multicast": is_multicast,
        "mac_assessment": assessment,
    }
