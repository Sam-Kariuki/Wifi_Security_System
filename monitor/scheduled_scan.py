"""One-shot scanner intended for an external scheduler."""

import logging
from datetime import datetime, timezone
from pathlib import Path

from detection.device_detection import detect_devices
from database.database import (
    migrate_scan_runs,
    migrate_device_observation_scan_link,
    start_scan_run,
    finish_scan_run,
)


PROJECT_ROOT = Path(__file__).resolve().parents[1]
LOG_DIR = PROJECT_ROOT / "logs"
LOG_DIR.mkdir(parents=True, exist_ok=True)

logging.basicConfig(
    filename=LOG_DIR / "scheduled_scan.log",
    level=logging.INFO,
    format="%(asctime)s UTC %(levelname)s %(message)s",
)


def main():
    started = datetime.now(timezone.utc).isoformat(timespec="seconds")
    scan_run_id = None

    logging.info("Scheduled network scan started.")

    try:
        migrate_scan_runs()
        migrate_device_observation_scan_link()
        scan_run_id = start_scan_run("scheduled")

        devices = detect_devices(scan_run_id=scan_run_id)
        device_count = len(devices)

        finish_scan_run(
            scan_run_id,
            "success",
            devices_observed=device_count,
        )

        logging.info(
            "Scheduled scan completed. Devices observed: %d",
            device_count,
        )

        print("Scheduled Wi-Fi security scan")
        print("Started:", started)
        print("Devices observed:", device_count)

        for device in devices:
            print(
                f"{device['ip']} | {device['mac']} | "
                f"{device['status']} | {device['vendor']} | "
                f"{device['address_type']}"
            )

        return 0

    except Exception as error:
        logging.exception("Scheduled scan failed.")

        if scan_run_id is not None:
            try:
                finish_scan_run(
                    scan_run_id,
                    "failed",
                    error_message=f"{type(error).__name__}: {error}",
                )
            except Exception:
                logging.exception(
                    "Could not finalize the failed scan-history record."
                )

        print("Scheduled scan failed. See logs/scheduled_scan.log.")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
