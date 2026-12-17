"""Centralized security-event severity policy."""

VALID_SEVERITIES = {"Low", "Medium", "High"}


def is_locally_administered_mac(mac_address):
    """Identify locally administered MAC addresses; this is not a threat verdict."""
    try:
        first_octet = int(
            mac_address.strip().replace("-", ":").split(":")[0], 16
        )
        return bool(first_octet & 0x02)
    except (AttributeError, TypeError, ValueError, IndexError):
        return False


def detection_severity(event_type, mac_address=None):
    """Apply consistent severity to device-detection events."""
    if event_type == "Possible MAC Identity Conflict":
        return "High"
    if event_type == "Possible Endpoint Identity Change":
        return "Low"
    if event_type == "Archived Device Rediscovered":
        return "Medium"
    if event_type == "Unauthorized Device":
        return "Low" if is_locally_administered_mac(mac_address) else "Medium"
    return "Medium"


def severity_explanation(event_type, severity, mac_address=None):
    """Return the rationale recorded with an event."""
    if event_type == "Possible MAC Identity Conflict":
        return (
            "High severity: recent successful authentication history links "
            "the same MAC address to multiple ACTIVE endpoint identities. "
            "This requires investigation but does not prove spoofing."
        )
    if event_type == "Possible Endpoint Identity Change":
        return (
            "Low severity: historical IP/MAC differences are review indicators, "
            "not proof of identity spoofing."
        )
    if event_type == "Unauthorized Device":
        if is_locally_administered_mac(mac_address):
            return (
                "Low severity: the locally administered MAC bit may occur with "
                "privacy randomization. Authorization is still required; this "
                "bit alone is not evidence of malicious activity."
            )
        return (
            "Medium severity: the observed MAC address has no active "
            "administrator authorization record."
        )
    if event_type == "Archived Device Rediscovered":
        return (
            "Medium severity: a previously archived device has reappeared "
            "and requires administrator review."
        )
    return f"{severity} severity: default event assessment."


def normalize_event_severity(event_type, severity, mac_address=None):
    """Validate severity and apply policy to known detection event types."""
    if severity not in VALID_SEVERITIES:
        raise ValueError("Severity must be Low, Medium or High.")
    if event_type in {
        "Unauthorized Device",
        "Possible MAC Identity Conflict",
        "Possible Endpoint Identity Change",
        "Archived Device Rediscovered",
    }:
        return detection_severity(event_type, mac_address)
    return severity
