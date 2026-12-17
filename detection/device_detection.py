from monitor.mac_analysis import analyze_mac_address
from monitor.device_discovery import discover_devices
from database.database import (
    save_device,
    update_device_status,
    get_device_archive_status,
    normalize_hostname,
)
from detection.authorized_devices import is_authorized
from security.device_identity import (
    assess_discovered_device,
    assess_mac_identity_conflict,
)
from security.event_severity import detection_severity
from security.event_logger import (
    log_security_event,
    security_event_exists
)


def detect_devices(scan_run_id=None):
    """
    Discover devices and classify them using authorization records
    and recent successful endpoint authentication.

    A changed MAC is a review indicator only. It does not prove
    identity or grant authorization.
    """
    devices = discover_devices()
    results = []

    for device in devices:
        ip_address = device["ip"]
        mac_address = device["mac"].upper().strip()
        hostname = normalize_hostname(device.get("hostname"))

        archive_info = get_device_archive_status(mac_address)

        save_device(
            ip_address,
            mac_address,
            hostname=hostname,
            scan_run_id=scan_run_id,
            hostname_source=device.get("hostname_source", "unknown"),
        )

        identity_info = assess_discovered_device(
            ip_address,
            mac_address,
        )
        identity_assessment = identity_info["assessment"]

        # Recent successful authentication history is supporting evidence.
        # A conflict never authenticates or blocks the observed device.
        mac_conflict = assess_mac_identity_conflict(mac_address)

        if mac_conflict["conflict"]:
            if not security_event_exists(
                mac_address,
                "Possible MAC Identity Conflict"
            ):
                conflicting_ids = ", ".join(mac_conflict["identity_ids"])
                log_security_event(
                    event_type="Possible MAC Identity Conflict",
                    ip_address=ip_address,
                    mac_address=mac_address,
                    severity="High",
                    description=(
                        "The observed MAC address appears in recent successful "
                        "Ed25519 authentication history for multiple ACTIVE "
                        "endpoint identities. Conflicting identity IDs: "
                        f"{conflicting_ids}. This is a high-priority "
                        "investigation indicator, not proof of MAC spoofing. "
                        "Identity reassignment, endpoint changes or metadata "
                        "errors may explain the conflict. The current network "
                        "observation has not been cryptographically verified."
                    )
                )

        if archive_info and archive_info["is_archived"]:
            status = "Archived — Review Required"

            if not security_event_exists(
                mac_address,
                "Archived Device Rediscovered"
            ):
                log_security_event(
                    event_type="Archived Device Rediscovered",
                    ip_address=ip_address,
                    mac_address=mac_address,
                    severity="Medium",
                    description=(
                        "A previously archived device was observed again. "
                        "Administrator verification is required before "
                        "the device can be restored."
                    )
                )

        else:
            # Identity history is supporting evidence, not authorization.
            if identity_assessment == "POSSIBLE_MAC_CHANGE":
                if not security_event_exists(
                    mac_address,
                    "Possible Endpoint Identity Change"
                ):
                    log_security_event(
                        event_type="Possible Endpoint Identity Change",
                        ip_address=ip_address,
                        mac_address=mac_address,
                        severity="Low",
                        description=(
                            "A recently authenticated ACTIVE endpoint identity "
                            "was previously observed at this IP address using "
                            "a different MAC address. This is a review indicator "
                            "only; the current device has not been cryptographically "
                            "verified. IP reuse or network changes may explain "
                            "the difference."
                        )
                    )

            # Only administrator-approved MAC authorization grants this status.
            if is_authorized(mac_address):
                status = "Authorized"
            else:
                status = "Potentially Unauthorized"

                if not security_event_exists(
                    mac_address,
                    "Unauthorized Device"
                ):
                    log_security_event(
                        event_type="Unauthorized Device",
                        ip_address=ip_address,
                        mac_address=mac_address,
                        severity=detection_severity("Unauthorized Device", mac_address),
                        description=(
                            "A network device was detected but its MAC address "
                            "is not registered as authorized. Recent endpoint "
                            "authentication history, if present, is supporting "
                            "evidence and does not grant authorization."
                        )
                    )

        if not (archive_info and archive_info["is_archived"]):
            update_device_status(mac_address, status)

        mac_analysis = analyze_mac_address(mac_address)

        results.append({
            "ip": ip_address,
            "mac": mac_address,
            "hostname": hostname,
            "scan_run_id": scan_run_id,
            "status": status,
            "identity_assessment": identity_assessment,
            "identity_id": identity_info["identity_id"],
            "identity_device_name": identity_info["device_name"],
            "identity_verified_at": identity_info["verified_at"],
            "mac_identity_conflict": mac_conflict["conflict"],
            "conflicting_identity_ids": mac_conflict["identity_ids"],
            "vendor": mac_analysis["vendor"],
            "address_type": mac_analysis["address_type"],
            "mac_assessment": mac_analysis["mac_assessment"],
        })

    return results




def test_unauthorized_device():
    """
    Controlled test of the unauthorized-device detection
    and security-event logging mechanism.

    This uses a fictional MAC address and does not
    interact with a real network device.

    The test also verifies duplicate-event prevention.
    """

    test_ip = "192.168.10.99"
    test_mac = "02-00-00-00-00-99"

    print("\nControlled Unauthorized Device Test")
    print("-" * 60)

    if is_authorized(test_mac):

        print(
            "TEST FAILED: Device is incorrectly authorized."
        )

    else:

        print(f"Test IP: {test_ip}")
        print(f"Test MAC: {test_mac}")
        print("Status: Potentially Unauthorized")

        # Check whether an event already exists
        if not security_event_exists(
            test_mac,
            "Unauthorized Device"
        ):

            log_security_event(
                event_type="Unauthorized Device",
                ip_address=test_ip,
                mac_address=test_mac,
                severity="Medium",
                description=(
                    "Controlled test event: a device was detected "
                    "whose MAC address is not registered as authorized."
                )
            )

            print("Test security event recorded successfully.")

        else:

            print(
                "Existing security event found for "
                f"{test_mac}. No duplicate event created."
            )


if __name__ == "__main__":

    print("\nWi-Fi Security Device Detection")
    print("=" * 60)

    detected_devices = detect_devices()

    if not detected_devices:

        print("No network devices detected.")

    else:

        for number, device in enumerate(
            detected_devices,
            start=1
        ):

            print(
                f"{number}. "
                f"IP: {device['ip']} | "
                f"MAC: {device['mac']} | "
                f"Status: {device['status']}"
            )

    print("=" * 60)

    print(
        f"Total devices detected: "
        f"{len(detected_devices)}"
    )