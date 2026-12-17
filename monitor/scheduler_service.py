"""Dedicated cross-platform recurring network scan scheduler.

Run separately from Flask:
    python -m monitor.scheduler_service

Settings are stored in SQLite. The process checks for changes and
rebuilds its in-memory schedule when the dashboard configuration changes.
"""

import logging
import os
import time
import uuid
from pathlib import Path

import schedule

from database.database import (
    initialize_application_database,
    start_scan_run,
    finish_scan_run,
)
from detection.device_detection import detect_devices
from monitor.scheduler_settings import (
    ensure_scheduler_schema,
    get_scheduler_settings,
    claim_or_refresh_scheduler_lease,
    release_scheduler_lease,
)


ROOT = Path(__file__).resolve().parents[1]
LOG_DIR = ROOT / "logs"
LOG_DIR.mkdir(parents=True, exist_ok=True)

logging.basicConfig(
    filename=LOG_DIR / "scheduler_service.log",
    level=logging.INFO,
    format="%(asctime)s UTC %(levelname)s %(message)s",
)

OWNER_TOKEN = str(uuid.uuid4())


def run_scheduled_scan():
    scan_run_id = None
    logging.info("Recurring scheduled scan started.")
    try:
        scan_run_id = start_scan_run("scheduled")
        devices = detect_devices(scan_run_id=scan_run_id)
        finish_scan_run(
            scan_run_id,
            "success",
            devices_observed=len(devices),
        )
        logging.info(
            "Recurring scan completed. Devices observed: %d",
            len(devices),
        )
    except Exception as error:
        logging.exception("Recurring scheduled scan failed.")
        if scan_run_id is not None:
            try:
                finish_scan_run(
                    scan_run_id,
                    "failed",
                    error_message=f"{type(error).__name__}: {error}",
                )
            except Exception:
                logging.exception("Could not finalize failed scan history.")


def configure_schedule(settings):
    schedule.clear()
    if settings["enabled"]:
        schedule.every(settings["interval_minutes"]).minutes.do(
            run_scheduled_scan
        )
        logging.info(
            "Recurring scans enabled; interval=%s minutes.",
            settings["interval_minutes"],
        )
    else:
        logging.info("Recurring scans are disabled in dashboard settings.")


def main():
    initialize_application_database()
    ensure_scheduler_schema()

    if not claim_or_refresh_scheduler_lease(OWNER_TOKEN):
        logging.info(
            "Another scheduler process already holds the active lease. "
            "This duplicate instance will exit normally."
        )
        print("A scheduler process is already running.")
        return 0

    logging.info("Scheduler service started.")
    print("Wi-Fi scheduler service started.")
    print("Settings are read from the dashboard configuration.")

    current_settings = None
    last_settings_check = 0.0
    last_lease_refresh = 0.0

    try:
        while True:
            now = time.monotonic()

            if now - last_lease_refresh >= 5:
                if not claim_or_refresh_scheduler_lease(OWNER_TOKEN):
                    logging.error("Scheduler lease was lost. Stopping.")
                    return 1
                last_lease_refresh = now

            if now - last_settings_check >= 2:
                settings = get_scheduler_settings()
                signature = (
                    settings["enabled"],
                    settings["interval_minutes"],
                )
                if signature != current_settings:
                    configure_schedule(settings)
                    current_settings = signature
                last_settings_check = now

            schedule.run_pending()
            time.sleep(1)

    except KeyboardInterrupt:
        logging.info("Scheduler service stopped by keyboard interrupt.")
        print("Scheduler service stopped.")
        return 0
    except Exception:
        logging.exception("Scheduler service stopped unexpectedly.")
        raise
    finally:
        schedule.clear()
        release_scheduler_lease(OWNER_TOKEN)


if __name__ == "__main__":
    raise SystemExit(main())
