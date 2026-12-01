from monitor.mac_analysis import analyze_mac_address
from monitor.device_discovery import discover_devices
from database.database import (
    save_device,
    update_device_status,
    get_device_archive_status
)
from detection.authorized_devices import is_authorized
from security.event_logger import (
    log_security_event,
    security_event_exists
)




def detect_devices():
    """
    Discover network devices and determine their authorization status.

    Archived devices are flagged for administrator review.
    Their existing status and archive state are preserved.
    Every discovery is recorded in device observation history.
    """

    devices = discover_devices()

    results = []

    for device in devices:

        ip_address = device["ip"]
        mac_address = device["mac"].upper().strip()

        # Check the device's archive state before classification
        archive_info = get_device_archive_status(mac_address)

        # Record the discovery and preserve observation history
        save_device(
            ip_address,
            mac_address
        )

        # Handle previously archived devices
        if archive_info and archive_info["is_archived"]:

            status = "Archived — Review Required"

            print(
                f"Archived device observed again: {mac_address}. "
                "Administrator review required."
            )

            # Record archived-device rediscovery without duplicates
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

                print(
                    f"Existing archived-device review event found for "
                    f"{mac_address}. No duplicate event created."
                )

        else:

            # Check whether the device is authorized
            if is_authorized(mac_address):

                status = "Authorized"

            else:

                status = "Potentially Unauthorized"

                # Prevent duplicate unauthorized-device events
                if not security_event_exists(
                    mac_address,
                    "Unauthorized Device"
                ):

                    log_security_event(
                        event_type="Unauthorized Device",
                        ip_address=ip_address,
                        mac_address=mac_address,
                        severity="Medium",
                        description=(
                            "A network device was detected but its "
                            "MAC address is not registered as authorized."
                        )
                    )

                else:

                    print(
                        f"Existing security event found for "
                        f"{mac_address}. No duplicate event created."
                    )

            # Update status only for non-archived devices
            update_device_status(
                mac_address,
                status
            )

        mac_analysis = analyze_mac_address(mac_address)

        results.append({
            "ip": ip_address,
            "mac": mac_address,
            "status": status,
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