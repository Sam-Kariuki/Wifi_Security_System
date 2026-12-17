import os
import sqlite3
from pathlib import Path
from datetime import datetime, timezone

# ============================================================
# ADMINISTRATOR AUTHENTICATION DATABASE
# ============================================================

def create_authentication_tables():
    """
    Create administrator authentication and audit tables.

    Existing project tables and records are preserved.
    Safe to execute repeatedly.
    """

    connection = get_connection()
    cursor = connection.cursor()

    try:

        # Administrator accounts
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS administrators (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL COLLATE NOCASE UNIQUE,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL,
                is_active INTEGER NOT NULL DEFAULT 1
                    CHECK (is_active IN (0, 1))
            )
        """)

        # Authentication audit trail
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS authentication_audit (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                administrator_id INTEGER,
                username TEXT NOT NULL,
                action TEXT NOT NULL,
                success INTEGER NOT NULL
                    CHECK (success IN (0, 1)),
                timestamp TEXT NOT NULL,
                source_ip TEXT,
                FOREIGN KEY (administrator_id)
                    REFERENCES administrators(id)
            )
        """)

        # Improve audit record searches
        cursor.execute("""
            CREATE INDEX IF NOT EXISTS
            idx_authentication_audit_timestamp
            ON authentication_audit(timestamp)
        """)

        connection.commit()

        print("Authentication database tables created successfully.")

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


# ============================================================
# DATABASE CONFIGURATION
# ============================================================

BASE_DIR = Path(__file__).resolve().parent

DATABASE_FILE = Path(os.environ.get("WIFI_SECURITY_DB", str(BASE_DIR / "wifi_security.db"))).expanduser().resolve()


# ============================================================
# DATABASE CONNECTION
# ============================================================

def get_connection():
    """
    Create a SQLite connection with foreign-key enforcement enabled.
    """
    connection = sqlite3.connect(DATABASE_FILE)
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


# ============================================================
# DATABASE CREATION
# ============================================================

def create_database():
    """
    Create the required database tables.

    Existing tables and records are preserved.
    """

    connection = get_connection()
    cursor = connection.cursor()


    # ========================================================
    # DEVICES TABLE
    # ========================================================

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS devices (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip_address TEXT NOT NULL,
            mac_address TEXT NOT NULL UNIQUE,
            hostname TEXT,
            hostname_source TEXT NOT NULL DEFAULT 'unknown',
            status TEXT NOT NULL DEFAULT 'Unknown',
            first_seen TEXT NOT NULL,
            last_seen TEXT NOT NULL
        )
    """)


    # ========================================================
    # AUTHORIZED DEVICES TABLE
    # ========================================================

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS authorized_devices (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            mac_address TEXT NOT NULL UNIQUE,
            device_name TEXT NOT NULL,
            owner_type TEXT,
            status TEXT NOT NULL DEFAULT 'Authorized'
        )
    """)


    # ========================================================
    # SECURITY EVENTS TABLE
    # ========================================================

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS security_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_type TEXT NOT NULL,
            ip_address TEXT,
            mac_address TEXT,
            timestamp TEXT NOT NULL,
            severity TEXT NOT NULL,
            description TEXT,

            status TEXT NOT NULL DEFAULT 'Open',

            classification TEXT NOT NULL
                DEFAULT 'Unclassified',

            investigation_notes TEXT,

            resolution_notes TEXT,

            investigated_at TEXT,

            resolved_at TEXT
        )
    """)


    # ========================================================
    # DEVICE OBSERVATION HISTORY
    # ========================================================

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS device_observations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip_address TEXT NOT NULL,
            mac_address TEXT NOT NULL,
            hostname TEXT,
            observed_at TEXT NOT NULL,
            hostname_source TEXT NOT NULL DEFAULT 'unknown'
        )
    """)


    connection.commit()

    connection.close()


# ============================================================
# SECURITY EVENT DATABASE MIGRATION
# ============================================================

def migrate_security_events():
    """
    Add event-management fields to an existing
    security_events table.

    This function is safe to run against the existing
    project database because it only adds missing columns.
    Existing security events are preserved.
    """

    connection = get_connection()
    cursor = connection.cursor()


    # Get the existing columns
    cursor.execute("""
        PRAGMA table_info(security_events)
    """)

    existing_columns = {
        column[1]
        for column in cursor.fetchall()
    }


    # --------------------------------------------------------
    # Add status
    # --------------------------------------------------------

    if "status" not in existing_columns:

        cursor.execute("""
            ALTER TABLE security_events
            ADD COLUMN status TEXT
            NOT NULL
            DEFAULT 'Open'
        """)

        print(
            "Added security event field: status"
        )


    # --------------------------------------------------------
    # Add classification
    # --------------------------------------------------------

    if "classification" not in existing_columns:

        cursor.execute("""
            ALTER TABLE security_events
            ADD COLUMN classification TEXT
            NOT NULL
            DEFAULT 'Unclassified'
        """)

        print(
            "Added security event field: classification"
        )


    # --------------------------------------------------------
    # Add investigation notes
    # --------------------------------------------------------

    if "investigation_notes" not in existing_columns:

        cursor.execute("""
            ALTER TABLE security_events
            ADD COLUMN investigation_notes TEXT
        """)

        print(
            "Added security event field: investigation_notes"
        )


    # --------------------------------------------------------
    # Add resolution notes
    # --------------------------------------------------------

    if "resolution_notes" not in existing_columns:

        cursor.execute("""
            ALTER TABLE security_events
            ADD COLUMN resolution_notes TEXT
        """)

        print(
            "Added security event field: resolution_notes"
        )


    # --------------------------------------------------------
    # Add investigation timestamp
    # --------------------------------------------------------

    if "investigated_at" not in existing_columns:

        cursor.execute("""
            ALTER TABLE security_events
            ADD COLUMN investigated_at TEXT
        """)

        print(
            "Added security event field: investigated_at"
        )


    # --------------------------------------------------------
    # Add resolution timestamp
    # --------------------------------------------------------

    if "resolved_at" not in existing_columns:

        cursor.execute("""
            ALTER TABLE security_events
            ADD COLUMN resolved_at TEXT
        """)

        print(
            "Added security event field: resolved_at"
        )


    connection.commit()

    connection.close()


# ============================================================
# DEVICE STATUS UPDATE
# ============================================================

def update_device_status(mac_address, status):
    """
    Update the authorization/security status of a device.

    Archived devices are protected from automatic status changes.
    Their historical status and forensic records are preserved.
    """

    connection = get_connection()
    cursor = connection.cursor()

    try:
        mac_address = mac_address.upper().strip()

        cursor.execute("""
            UPDATE devices
            SET status = ?
            WHERE UPPER(TRIM(mac_address)) = ?
              AND is_archived = 0
        """, (
            status,
            mac_address
        ))

        updated = cursor.rowcount > 0

        connection.commit()

        return updated

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()

def get_device_archive_status(mac_address):
    """
    Retrieve a device's archive state without modifying records.
    """

    connection = get_connection()
    cursor = connection.cursor()

    try:
        mac_address = mac_address.upper().strip()

        cursor.execute("""
            SELECT id, status, is_archived
            FROM devices
            WHERE UPPER(TRIM(mac_address)) = ?
        """, (mac_address,))

        device = cursor.fetchone()

        if device is None:
            return None

        return {
            "id": device[0],
            "status": device[1],
            "is_archived": bool(device[2])
        }

    finally:
        connection.close()

# ============================================================
# DEVICE OWNERSHIP AND HOSTNAME NORMALIZATION
# ============================================================

DEVICE_OWNER_TYPES = (
    "School", "Staff", "Student", "Visitor",
    "Researcher", "Personal", "Other",
)


def normalize_device_owner_type(value):
    """Validate and normalize a device ownership category."""
    supplied = str(value or "School").strip()
    for allowed in DEVICE_OWNER_TYPES:
        if supplied.casefold() == allowed.casefold():
            return allowed
    raise ValueError("Select a valid device ownership category.")


def normalize_hostname(value):
    """Normalize a discovered hostname; None means unavailable."""
    if value is None:
        return None
    hostname = str(value).strip().rstrip(".").lower()
    if not hostname:
        return None
    return hostname[:253]


# ============================================================
# SAVE DEVICE
# ============================================================

def save_device(
    ip_address,
    mac_address,
    hostname=None,
    scan_run_id=None,
    hostname_source="unknown",
):
    """
    Save a discovered device and append its observation.

    Hostname source is supporting context only. It is not proof
    of device identity or authorization.
    """
    connection = get_connection()

    try:
        cursor = connection.cursor()
        current_time = datetime.now(timezone.utc).isoformat(
            timespec="seconds"
        )

        mac_address = mac_address.upper().strip()
        hostname = normalize_hostname(hostname)

        allowed_sources = {
            "neighbour", "arp", "ptr", "netbios", "mdns", "unknown"
        }
        hostname_source = str(hostname_source or "unknown").strip().lower()
        if hostname_source not in allowed_sources:
            hostname_source = "unknown"
        if hostname is None:
            hostname_source = "unknown"

        source_priority = {
            "unknown": 0,
            "mdns": 1,
            "netbios": 2,
            "ptr": 3,
            "arp": 4,
            "neighbour": 5,
        }

        cursor.execute(
            "SELECT id, hostname, hostname_source "
            "FROM devices WHERE mac_address = ?",
            (mac_address,),
        )
        existing = cursor.fetchone()

        if existing:
            old_hostname = existing[1]
            old_source = existing[2] or "unknown"

            keep_new = (
                hostname is not None
                and (
                    old_hostname is None
                    or source_priority.get(hostname_source, 0)
                    >= source_priority.get(old_source, 0)
                )
            )

            if keep_new:
                cursor.execute("""
                    UPDATE devices
                    SET ip_address = ?,
                        hostname = ?,
                        hostname_source = ?,
                        last_seen = ?
                    WHERE mac_address = ?
                """, (
                    ip_address, hostname, hostname_source,
                    current_time, mac_address,
                ))
            else:
                cursor.execute("""
                    UPDATE devices
                    SET ip_address = ?, last_seen = ?
                    WHERE mac_address = ?
                """, (ip_address, current_time, mac_address))

            action = "updated"
        else:
            cursor.execute("""
                INSERT INTO devices (
                    ip_address, mac_address, hostname,
                    hostname_source, status, first_seen, last_seen
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (
                ip_address, mac_address, hostname, hostname_source,
                "Unknown", current_time, current_time,
            ))
            action = "added"

        cursor.execute("""
            INSERT INTO device_observations (
                ip_address, mac_address, hostname,
                observed_at, scan_run_id, hostname_source
            )
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            ip_address, mac_address, hostname,
            current_time, scan_run_id, hostname_source,
        ))

        observation_id = cursor.lastrowid

        from security.evidence_chain import append_chain_record

        append_chain_record(
            cursor,
            "DEVICE_OBSERVATION",
            observation_id,
            {
                "ip_address": ip_address,
                "mac_address": mac_address,
                "hostname": hostname,
                "observed_at": current_time,
                "scan_run_id": scan_run_id,
                "hostname_source": hostname_source,
            },
            current_time,
        )

        connection.commit()
        return action

    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def _normalize_management_mac(mac_address):
    """Normalize and validate a MAC address."""

    import re

    mac_address = mac_address.strip().upper().replace(":", "-")

    if not re.fullmatch(r"(?:[0-9A-F]{2}-){5}[0-9A-F]{2}", mac_address):
        raise ValueError("Invalid MAC address format.")

    return mac_address


def _record_device_management_action(
    cursor,
    device_id,
    mac_address,
    action,
    administrator_id,
    administrator_username,
    details,
    timestamp
):
    """Insert an administrator action into the audit trail."""

    cursor.execute("""
        INSERT INTO device_management_audit (
            device_id,
            mac_address,
            action,
            administrator_id,
            administrator_username,
            details,
            timestamp
        )
        VALUES (?, ?, ?, ?, ?, ?, ?)
    """, (
        device_id,
        mac_address,
        action,
        administrator_id,
        administrator_username,
        details,
        timestamp
    ))

    from security.evidence_chain import append_chain_record

    append_chain_record(
        cursor,
        "DEVICE_MANAGEMENT",
        cursor.lastrowid,
        {
            "device_id": device_id,
            "mac_address": mac_address,
            "action": action,
            "administrator_id": administrator_id,
            "administrator_username": administrator_username,
            "details": details,
        },
        timestamp,
    )


def get_device_management_audit(
    search_term="",
    action="",
    page=1,
    per_page=50
):
    """
    Retrieve device-management audit records for the
    administrator's read-only audit viewer.

    Supports MAC/administrator username searching,
    action filtering and pagination.
    Audit records are never modified or deleted.
    """

    search_term = (search_term or "").strip()
    action = (action or "").strip()

    try:
        page = max(1, int(page))
    except (TypeError, ValueError):
        page = 1

    per_page = max(1, min(int(per_page), 100))
    offset = (page - 1) * per_page

    connection = get_connection()

    try:
        cursor = connection.cursor()

        cursor.execute("""
            SELECT DISTINCT action
            FROM device_management_audit
            ORDER BY action COLLATE NOCASE
        """)
        available_actions = [row[0] for row in cursor.fetchall()]

        if action not in available_actions:
            action = ""

        conditions = []
        parameters = []

        if search_term:
            conditions.append("""
                (
                    LOWER(mac_address) LIKE LOWER(?)
                    OR LOWER(administrator_username) LIKE LOWER(?)
                )
            """)
            pattern = f"%{search_term}%"
            parameters.extend([pattern, pattern])

        if action:
            conditions.append("action = ?")
            parameters.append(action)

        where_clause = (
            "WHERE " + " AND ".join(conditions)
            if conditions else ""
        )

        cursor.execute(
            f"""
            SELECT COUNT(*)
            FROM device_management_audit
            {where_clause}
            """,
            parameters
        )
        total_records = cursor.fetchone()[0]

        cursor.execute(
            f"""
            SELECT
                id,
                device_id,
                mac_address,
                action,
                administrator_id,
                administrator_username,
                details,
                timestamp
            FROM device_management_audit
            {where_clause}
            ORDER BY id DESC
            LIMIT ? OFFSET ?
            """,
            parameters + [per_page, offset]
        )

        records = cursor.fetchall()

        return {
            "records": records,
            "total_records": total_records,
            "available_actions": available_actions,
            "selected_action": action,
            "page": page,
            "per_page": per_page,
            "total_pages": max(
                1,
                (total_records + per_page - 1) // per_page
            )
        }

    finally:
        connection.close()


# ============================================================
# ARCHIVE DEVICE
# ============================================================

def archive_device(mac_address, administrator_id, administrator_username):
    """Archive a device while preserving its forensic history."""

    from datetime import datetime, timezone

    mac_address = _normalize_management_mac(mac_address)
    timestamp = datetime.now(timezone.utc).isoformat(timespec="seconds")

    connection = get_connection()
    cursor = connection.cursor()

    try:
        cursor.execute("""
            SELECT id, is_archived
            FROM devices
            WHERE UPPER(TRIM(mac_address)) = ?
        """, (mac_address,))

        device = cursor.fetchone()

        if not device or device[1]:
            return False

        cursor.execute("""
            UPDATE devices
            SET is_archived = 1,
                archived_at = ?,
                archived_by = ?
            WHERE id = ?
        """, (timestamp, administrator_id, device[0]))

        _record_device_management_action(
            cursor, device[0], mac_address,
            "DEVICE_ARCHIVED", administrator_id,
            administrator_username,
            "Device archived by administrator.",
            timestamp
        )

        connection.commit()
        return True

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


# ============================================================
# RESTORE DEVICE
# ============================================================

def restore_device(
    mac_address,
    administrator_id,
    administrator_username,
    review_notes=None
):
    """Restore an archived device and record the administrator's justification."""

    from datetime import datetime, timezone

    mac_address = _normalize_management_mac(mac_address)
    review_notes = (review_notes or "").strip()

    if len(review_notes) > 2000:
        raise ValueError("Restoration justification cannot exceed 2000 characters.")

    if not review_notes:
        review_notes = "Device restored after administrator review."

    timestamp = datetime.now(timezone.utc).isoformat(timespec="seconds")

    connection = get_connection()
    cursor = connection.cursor()

    try:
        cursor.execute("""
            SELECT id, is_archived
            FROM devices
            WHERE UPPER(TRIM(mac_address)) = ?
        """, (mac_address,))

        device = cursor.fetchone()

        if not device or not device[1]:
            return False

        cursor.execute("""
            UPDATE devices
            SET is_archived = 0
            WHERE id = ?
        """, (device[0],))

        _record_device_management_action(
            cursor,
            device[0],
            mac_address,
            "DEVICE_RESTORED",
            administrator_id,
            administrator_username,
            "Restoration justification: " + review_notes,
            timestamp
        )

        connection.commit()
        return True

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


# ============================================================
# AUTHORIZE DEVICE
# ============================================================

def authorize_device(
    mac_address,
    device_name,
    administrator_id,
    administrator_username,
    owner_type="School"
):
    """Authorize a discovered device and record the administrator."""

    from datetime import datetime, timezone

    mac_address = _normalize_management_mac(mac_address)
    owner_type = normalize_device_owner_type(owner_type)

    device_name = device_name.strip()
    if not device_name:
        raise ValueError("Device name is required.")

    timestamp = datetime.now(timezone.utc).isoformat(timespec="seconds")

    connection = get_connection()
    cursor = connection.cursor()

    try:
        cursor.execute("""
            SELECT id, is_archived
            FROM devices
            WHERE UPPER(TRIM(mac_address)) = ?
        """, (mac_address,))

        device = cursor.fetchone()

        if not device:
            return False

        if device[1]:
            raise ValueError(
                "Archived devices must be reviewed and restored first."
            )

        device_id = device[0]

        cursor.execute("""
            SELECT id, status
            FROM authorized_devices
            WHERE UPPER(TRIM(mac_address)) = ?
        """, (mac_address,))

        existing = cursor.fetchone()

        if existing and existing[1] == "Authorized":
            return False

        if existing:
            cursor.execute("""
                UPDATE authorized_devices
                SET device_name = ?,
                    owner_type = ?,
                    status = 'Authorized',
                    authorized_at = ?,
                    authorized_by = ?,
                    deactivated_at = NULL,
                    deactivated_by = NULL
                WHERE id = ?
            """, (
                device_name, owner_type, timestamp,
                administrator_id, existing[0]
            ))

        else:
            cursor.execute("""
                INSERT INTO authorized_devices (
                    mac_address,
                    device_name,
                    owner_type,
                    status,
                    authorized_at,
                    authorized_by
                )
                VALUES (?, ?, ?, 'Authorized', ?, ?)
            """, (
                mac_address, device_name, owner_type,
                timestamp, administrator_id
            ))

        cursor.execute("""
            UPDATE devices
            SET status = 'Authorized'
            WHERE id = ?
        """, (device_id,))

        _record_device_management_action(
            cursor, device_id, mac_address,
            "DEVICE_AUTHORIZED", administrator_id,
            administrator_username,
            f"Device authorized: {device_name}",
            timestamp
        )


        # Resolve only open unauthorized-device events for this MAC.
        # Other event types and the original event classification are preserved.
        cursor.execute("""
            SELECT
                id, status, classification,
                investigation_notes, resolution_notes
            FROM security_events
            WHERE UPPER(REPLACE(mac_address, ':', '-')) = ?
              AND event_type = 'Unauthorized Device'
              AND status IN ('Open', 'Under Investigation')
        """, (mac_address,))

        related_events = cursor.fetchall()

        from security.evidence_chain import append_chain_record

        for event in related_events:
            (
                event_id,
                old_status,
                old_classification,
                investigation_notes,
                old_resolution_notes,
            ) = event

            resolution_note = (
                f"Automatically resolved after device authorization. "
                f"Device: {device_name}. "
                f"Authorized by {administrator_username} "
                f"(administrator ID {administrator_id}). "
                f"Original detection record and classification preserved."
            )
            combined_notes = "\n".join(
                item for item in (old_resolution_notes or "", resolution_note)
                if item
            )

            cursor.execute("""
                UPDATE security_events
                SET status = 'Resolved',
                    investigated_at = COALESCE(investigated_at, ?),
                    resolved_at = ?,
                    resolution_notes = ?
                WHERE id = ?
            """, (timestamp, timestamp, combined_notes, event_id))

            cursor.execute("""
                INSERT INTO security_event_investigation_history (
                    event_id,
                    administrator_id,
                    administrator_username,
                    old_status,
                    new_status,
                    old_classification,
                    new_classification,
                    investigation_notes,
                    resolution_notes,
                    timestamp
                )
                VALUES (?, ?, ?, ?, 'Resolved', ?, ?, ?, ?, ?)
            """, (
                event_id,
                administrator_id,
                administrator_username,
                old_status,
                old_classification,
                old_classification,
                investigation_notes,
                resolution_note,
                timestamp,
            ))

            history_id = cursor.lastrowid
            append_chain_record(
                cursor,
                "SECURITY_EVENT_INVESTIGATION",
                history_id,
                {
                    "event_id": event_id,
                    "administrator_id": administrator_id,
                    "administrator_username": administrator_username,
                    "action": "AUTOMATIC_RESOLUTION_AFTER_AUTHORIZATION",
                    "old_status": old_status,
                    "new_status": "Resolved",
                    "old_classification": old_classification,
                    "new_classification": old_classification,
                    "resolution_notes": resolution_note,
                    "device_mac": mac_address,
                    "device_name": device_name,
                },
                timestamp,
            )

        connection.commit()
        return True

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


# ============================================================
# CENTRALIZED APPLICATION DATABASE INITIALIZATION
# ============================================================



# ============================================================
# DEVICE OBSERVATION SCAN-RUN LINK MIGRATION
# ============================================================

def migrate_device_observation_scan_link():
    """
    Add an optional scan-run reference to device observations.

    Historical observations remain unchanged and retain NULL
    scan_run_id values. Safe to execute repeatedly.
    """
    connection = get_connection()

    try:
        cursor = connection.cursor()
        cursor.execute("PRAGMA table_info(device_observations)")
        columns = {row[1] for row in cursor.fetchall()}

        if "scan_run_id" not in columns:
            cursor.execute("""
                ALTER TABLE device_observations
                ADD COLUMN scan_run_id INTEGER
            """)

        cursor.execute("""
            CREATE INDEX IF NOT EXISTS
            idx_device_observations_scan_run
            ON device_observations(scan_run_id)
        """)

        connection.commit()

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()



# ============================================================
# HOSTNAME SOURCE MIGRATION
# ============================================================

def migrate_hostname_sources():
    """
    Add hostname-source metadata without modifying historical
    hostname values, observations, or evidence-chain records.
    """
    connection = get_connection()
    try:
        cursor = connection.cursor()

        for table in ("devices", "device_observations"):
            cursor.execute(f"PRAGMA table_info({table})")
            columns = {row[1] for row in cursor.fetchall()}

            if "hostname_source" not in columns:
                cursor.execute(
                    f"ALTER TABLE {table} "
                    "ADD COLUMN hostname_source TEXT "
                    "NOT NULL DEFAULT 'unknown'"
                )

        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()

def initialize_application_database():
    """
    Initialize application tables and apply existing migrations.

    Safe to execute on every application startup.
    Existing records are preserved.
    """

    create_database()
    create_authentication_tables()
    migrate_security_events()
    migrate_device_management()
    migrate_device_identity()
    migrate_device_enrollment_invitations()
    migrate_device_enrollment_codes()
    migrate_evidence_chain()
    migrate_administrator_invitations()
    migrate_administrator_roles()
    migrate_scan_runs()
    migrate_device_observation_scan_link()
    migrate_hostname_sources()

    print("Application database initialization completed.")


# ============================================================
# DEACTIVATE DEVICE AUTHORIZATION
# ============================================================

def deactivate_device_authorization(
    mac_address,
    administrator_id,
    administrator_username
):
    """Deactivate authorization without deleting its record."""

    from datetime import datetime, timezone

    mac_address = _normalize_management_mac(mac_address)
    timestamp = datetime.now(timezone.utc).isoformat(timespec="seconds")

    connection = get_connection()
    cursor = connection.cursor()

    try:
        cursor.execute("""
            SELECT id
            FROM authorized_devices
            WHERE UPPER(TRIM(mac_address)) = ?
            AND status = 'Authorized'
        """, (mac_address,))

        authorization = cursor.fetchone()

        if not authorization:
            return False

        cursor.execute("""
            SELECT id
            FROM devices
            WHERE UPPER(TRIM(mac_address)) = ?
        """, (mac_address,))

        device = cursor.fetchone()
        device_id = device[0] if device else None

        cursor.execute("""
            UPDATE authorized_devices
            SET status = 'Deactivated',
                deactivated_at = ?,
                deactivated_by = ?
            WHERE id = ?
        """, (timestamp, administrator_id, authorization[0]))

        if device_id is not None:
            cursor.execute("""
                UPDATE devices
                SET status = 'Potentially Unauthorized'
                WHERE id = ?
            """, (device_id,))

        _record_device_management_action(
            cursor, device_id, mac_address,
            "AUTHORIZATION_DEACTIVATED", administrator_id,
            administrator_username,
            "Device authorization deactivated by administrator.",
            timestamp
        )

        connection.commit()
        return True

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()

# ============================================================
# MAIN DATABASE INITIALIZATION
# ============================================================

if __name__ == "__main__":

    print()
    print("=" * 60)
    print("WI-FI SECURITY DATABASE")
    print("=" * 60)
    print()

    # Create missing tables
    create_database()

    print(
        "Database tables verified."
    )

    print()

    # Upgrade existing security_events table
    migrate_security_events()

    print()

    print(
        "Database migration completed successfully."
    )

    print()

    print(
        f"Database location:"
    )

    print(
        DATABASE_FILE
    )

    print()

    print("=" * 60)



def migrate_device_management():
    """
    Safely add device-management fields and audit records.

    Existing devices, authorizations, observations and
    security events are preserved.
    """

    from datetime import timezone

    connection = get_connection()
    cursor = connection.cursor()

    try:
        # ------------------------------------------------
        # Inspect existing device columns
        # ------------------------------------------------

        cursor.execute("PRAGMA table_info(devices)")

        device_columns = {
            column[1] for column in cursor.fetchall()
        }

        device_additions = {
            "is_archived": """
                ALTER TABLE devices
                ADD COLUMN is_archived INTEGER
                NOT NULL DEFAULT 0
                CHECK (is_archived IN (0, 1))
            """,
            "archived_at": """
                ALTER TABLE devices
                ADD COLUMN archived_at TEXT
            """,
            "archived_by": """
                ALTER TABLE devices
                ADD COLUMN archived_by INTEGER
            """
        }

        for column, statement in device_additions.items():
            if column not in device_columns:
                cursor.execute(statement)
                print(f"Added devices column: {column}")

        # ------------------------------------------------
        # Inspect existing authorization columns
        # ------------------------------------------------

        cursor.execute("PRAGMA table_info(authorized_devices)")

        authorization_columns = {
            column[1] for column in cursor.fetchall()
        }

        authorization_additions = {
            "authorized_at": """
                ALTER TABLE authorized_devices
                ADD COLUMN authorized_at TEXT
            """,
            "authorized_by": """
                ALTER TABLE authorized_devices
                ADD COLUMN authorized_by INTEGER
            """,
            "deactivated_at": """
                ALTER TABLE authorized_devices
                ADD COLUMN deactivated_at TEXT
            """,
            "deactivated_by": """
                ALTER TABLE authorized_devices
                ADD COLUMN deactivated_by INTEGER
            """
        }

        for column, statement in authorization_additions.items():
            if column not in authorization_columns:
                cursor.execute(statement)
                print(
                    f"Added authorized_devices column: {column}"
                )

        # ------------------------------------------------
        # Ensure ownership field exists on older databases
        # ------------------------------------------------

        if "owner_type" not in authorization_columns:
            cursor.execute("""
                ALTER TABLE authorized_devices
                ADD COLUMN owner_type TEXT
            """)
            print("Added authorized_devices column: owner_type")

        cursor.execute("""
            UPDATE authorized_devices
            SET owner_type = 'School'
            WHERE owner_type IS NULL OR TRIM(owner_type) = ''
        """)

        # ------------------------------------------------
        # Device management audit table
        # ------------------------------------------------

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS device_management_audit (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                device_id INTEGER,
                mac_address TEXT NOT NULL,
                action TEXT NOT NULL,
                administrator_id INTEGER,
                administrator_username TEXT NOT NULL,
                details TEXT,
                timestamp TEXT NOT NULL
            )
        """)

        # ------------------------------------------------
        # Audit indexes
        # ------------------------------------------------

        cursor.execute("""
            CREATE INDEX IF NOT EXISTS
            idx_device_management_audit_timestamp
            ON device_management_audit(timestamp)
        """)

        cursor.execute("""
            CREATE INDEX IF NOT EXISTS
            idx_device_management_audit_mac
            ON device_management_audit(mac_address)
        """)

        connection.commit()

        print("Device-management migration completed successfully.")

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


# ============================================================
# PERSISTENT DEVICE IDENTITY DATABASE MIGRATION
# ============================================================

def migrate_device_identity():
    """
    Additive migration for persistent cryptographic device identity.

    Existing device records, observations, authorizations and
    security events are not modified or deleted.

    Safe to execute repeatedly.
    """

    connection = get_connection()
    cursor = connection.cursor()

    statements = [
        """
        CREATE TABLE IF NOT EXISTS device_identities (
            identity_id TEXT PRIMARY KEY,
            public_key BLOB NOT NULL UNIQUE
                CHECK (length(public_key) = 32),
            key_fingerprint TEXT NOT NULL UNIQUE,
            device_name TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'PENDING'
                CHECK (
                    status IN (
                        'PENDING', 'ACTIVE',
                        'SUSPENDED', 'REVOKED'
                    )
                ),
            created_at TEXT NOT NULL,
            last_verified_at TEXT,
            revoked_at TEXT,
            notes TEXT
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS device_identifiers (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            identity_id TEXT NOT NULL,
            identifier_type TEXT NOT NULL
                CHECK (
                    identifier_type IN ('MAC', 'HOSTNAME')
                ),
            identifier_value TEXT NOT NULL,
            first_seen TEXT NOT NULL,
            last_seen TEXT NOT NULL,
            FOREIGN KEY (identity_id)
                REFERENCES device_identities(identity_id)
                ON DELETE RESTRICT,
            UNIQUE (
                identity_id,
                identifier_type,
                identifier_value
            )
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS device_connection_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            identity_id TEXT NOT NULL,
            ip_address TEXT,
            mac_address TEXT,
            hostname TEXT,
            os_name TEXT,
            os_version TEXT,
            verified_at TEXT NOT NULL,
            challenge_id TEXT NOT NULL UNIQUE,
            metadata_json TEXT,
            FOREIGN KEY (identity_id)
                REFERENCES device_identities(identity_id)
                ON DELETE RESTRICT,
            FOREIGN KEY (challenge_id)
                REFERENCES device_identity_challenges(challenge_id)
                ON DELETE RESTRICT
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS device_identity_challenges (
            challenge_id TEXT PRIMARY KEY,
            identity_id TEXT NOT NULL,
            challenge_hash TEXT NOT NULL UNIQUE,
            issued_at TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            consumed_at TEXT,
            purpose TEXT NOT NULL DEFAULT 'AUTHENTICATION'
                CHECK (purpose = 'AUTHENTICATION'),
            FOREIGN KEY (identity_id)
                REFERENCES device_identities(identity_id)
                ON DELETE RESTRICT
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS device_identity_audit (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            identity_id TEXT,
            action TEXT NOT NULL,
            actor_type TEXT NOT NULL
                CHECK (
                    actor_type IN (
                        'ADMINISTRATOR', 'DEVICE', 'SYSTEM'
                    )
                ),
            actor_id TEXT,
            details TEXT,
            timestamp TEXT NOT NULL,
            FOREIGN KEY (identity_id)
                REFERENCES device_identities(identity_id)
                ON DELETE RESTRICT
        )
        """,
        """
        CREATE INDEX IF NOT EXISTS
        idx_device_identifiers_identity
        ON device_identifiers(identity_id)
        """,
        """
        CREATE INDEX IF NOT EXISTS
        idx_device_connection_identity
        ON device_connection_history(identity_id)
        """,
        """
        CREATE INDEX IF NOT EXISTS
        idx_device_connection_time
        ON device_connection_history(verified_at)
        """,
        """
        CREATE INDEX IF NOT EXISTS
        idx_device_challenges_expiry
        ON device_identity_challenges(expires_at)
        """,
        """
        CREATE INDEX IF NOT EXISTS
        idx_device_identity_audit_time
        ON device_identity_audit(timestamp)
        """
    ]

    try:
        cursor.execute("BEGIN IMMEDIATE")

        for statement in statements:
            cursor.execute(statement)

        connection.commit()

        print(
            "Persistent device identity migration "
            "completed successfully."
        )

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


# ============================================================
# DEVICE ENROLLMENT INVITATION MIGRATION
# ============================================================

def migrate_device_enrollment_invitations():
    """
    Add one-time administrator-issued endpoint enrollment invitations.

    Only token hashes are stored. Existing identities, device records,
    security events and forensic audit history are preserved.

    Safe to execute repeatedly.
    """

    connection = get_connection()
    cursor = connection.cursor()

    statements = [
        """
        CREATE TABLE IF NOT EXISTS device_enrollment_invitations (
            token_hash TEXT PRIMARY KEY
                CHECK (length(token_hash) = 64),

            created_by INTEGER NOT NULL,
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            consumed_at TEXT,

            consumed_identity_id TEXT,

            FOREIGN KEY (created_by)
                REFERENCES administrators(id)
                ON DELETE RESTRICT,

            FOREIGN KEY (consumed_identity_id)
                REFERENCES device_identities(identity_id)
                ON DELETE RESTRICT,

            CHECK (expires_at > created_at),

            CHECK (
                (consumed_at IS NULL AND consumed_identity_id IS NULL)
                OR
                (consumed_at IS NOT NULL
                 AND consumed_identity_id IS NOT NULL)
            )
        )
        """,
        """
        CREATE INDEX IF NOT EXISTS
        idx_enrollment_invitations_expiry
        ON device_enrollment_invitations(expires_at)
        """,
        """
        CREATE INDEX IF NOT EXISTS
        idx_enrollment_invitations_creator
        ON device_enrollment_invitations(created_by, created_at)
        """
    ]

    try:
        cursor.execute("BEGIN IMMEDIATE")

        for statement in statements:
            cursor.execute(statement)

        connection.commit()

        print(
            "Device enrollment invitation migration "
            "completed successfully."
        )

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()



# ============================================================
# NUMERIC DEVICE ENROLLMENT CODE MIGRATION
# ============================================================

def migrate_device_enrollment_codes():
    """
    Store administrator-issued numeric enrollment codes as hashes.
    Codes are single-use, expire, and have a limited attempt count.
    Safe to execute repeatedly.
    """
    connection = get_connection()

    try:
        cursor = connection.cursor()
        cursor.execute("BEGIN IMMEDIATE")

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS device_enrollment_codes (
                code_hash TEXT PRIMARY KEY
                    CHECK (length(code_hash) = 64),

                created_by INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,

                consumed_at TEXT,
                consumed_identity_id TEXT,

                failed_attempts INTEGER NOT NULL DEFAULT 0
                    CHECK (failed_attempts BETWEEN 0 AND 5),

                locked_at TEXT,

                FOREIGN KEY (created_by)
                    REFERENCES administrators(id)
                    ON DELETE RESTRICT,

                FOREIGN KEY (consumed_identity_id)
                    REFERENCES device_identities(identity_id)
                    ON DELETE RESTRICT,

                CHECK (expires_at > created_at),

                CHECK (
                    (consumed_at IS NULL
                     AND consumed_identity_id IS NULL)
                    OR
                    (consumed_at IS NOT NULL
                     AND consumed_identity_id IS NOT NULL)
                )
            )
        """)

        cursor.execute("""
            CREATE INDEX IF NOT EXISTS
            idx_device_enrollment_codes_expiry
            ON device_enrollment_codes(expires_at)
        """)

        cursor.execute("""
            CREATE INDEX IF NOT EXISTS
            idx_device_enrollment_codes_creator
            ON device_enrollment_codes(created_by, created_at)
        """)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS device_enrollment_code_attempts (
                source_hash TEXT PRIMARY KEY
                    CHECK (length(source_hash) = 64),
                failed_attempts INTEGER NOT NULL DEFAULT 0
                    CHECK (failed_attempts >= 0),
                window_started_at TEXT NOT NULL,
                locked_until TEXT
            )
        """)

        connection.commit()
        print("Numeric device enrollment-code migration completed.")

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


def migrate_evidence_chain():
    """Create the forensic evidence hash-chain table if required."""
    from security.evidence_chain import ensure_chain_table

    connection = get_connection()
    try:
        cursor = connection.cursor()
        ensure_chain_table(cursor)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS security_event_investigation_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id INTEGER NOT NULL,
                administrator_id INTEGER,
                administrator_username TEXT NOT NULL,
                old_status TEXT,
                new_status TEXT NOT NULL,
                old_classification TEXT,
                new_classification TEXT NOT NULL,
                investigation_notes TEXT,
                resolution_notes TEXT,
                timestamp TEXT NOT NULL,
                FOREIGN KEY (event_id)
                    REFERENCES security_events(id)
                    ON DELETE RESTRICT
            )
        """)

        cursor.execute("""
            CREATE INDEX IF NOT EXISTS
            idx_investigation_history_event
            ON security_event_investigation_history(event_id, id)
        """)

        connection.commit()
        print("Forensic evidence hash-chain migration completed.")
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


# ============================================================
# ADMINISTRATOR INVITATION DATABASE MIGRATION
# ============================================================

def migrate_administrator_invitations():
    """
    Create single-use, expiring administrator invitations.

    Only SHA-256 token hashes are stored.
    Existing administrator accounts and audit records are preserved.
    Safe to execute repeatedly.
    """

    connection = get_connection()
    cursor = connection.cursor()

    statements = [
        """
        CREATE TABLE IF NOT EXISTS administrator_invitations (
            token_hash TEXT PRIMARY KEY
                CHECK (length(token_hash) = 64),

            created_by INTEGER NOT NULL,
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            consumed_at TEXT,
            consumed_by INTEGER UNIQUE,

            FOREIGN KEY (created_by)
                REFERENCES administrators(id)
                ON DELETE RESTRICT,

            FOREIGN KEY (consumed_by)
                REFERENCES administrators(id)
                ON DELETE RESTRICT,

            CHECK (expires_at > created_at),

            CHECK (
                (consumed_at IS NULL AND consumed_by IS NULL)
                OR
                (consumed_at IS NOT NULL AND consumed_by IS NOT NULL)
            )
        )
        """,
        """
        CREATE INDEX IF NOT EXISTS
        idx_administrator_invitations_expiry
        ON administrator_invitations(expires_at)
        """,
        """
        CREATE INDEX IF NOT EXISTS
        idx_administrator_invitations_creator
        ON administrator_invitations(created_by, created_at)
        """
    ]

    try:
        cursor.execute("BEGIN IMMEDIATE")

        for statement in statements:
            cursor.execute(statement)

        connection.commit()
        print("Administrator invitation migration completed successfully.")

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()




# ============================================================
# ADMINISTRATOR ROLE MIGRATION
# ============================================================

def migrate_administrator_roles():
    """Safely preserve the existing OWNER/VIEWER database roles."""

    connection = get_connection()

    try:
        cursor = connection.cursor()
        cursor.execute("BEGIN IMMEDIATE")

        columns = {
            row[1]
            for row in cursor.execute(
                "PRAGMA table_info(administrators)"
            ).fetchall()
        }

        if "role" not in columns:
            cursor.execute("""
                ALTER TABLE administrators
                ADD COLUMN role TEXT NOT NULL DEFAULT 'VIEWER'
                CHECK (role IN ('OWNER', 'VIEWER'))
            """)

        connection.commit()
        print("Administrator role migration completed successfully.")

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()

def migrate_scan_runs():
    """
    Create persistent network scan history.

    Existing project records are preserved.
    Safe to execute repeatedly.
    """

    connection = get_connection()

    try:
        cursor = connection.cursor()

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS scan_runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,

                source TEXT NOT NULL
                    CHECK (source IN ('manual', 'scheduled')),

                status TEXT NOT NULL
                    CHECK (
                        status IN ('running', 'success', 'failed')
                    ),

                started_at TEXT NOT NULL,
                finished_at TEXT,

                devices_observed INTEGER
                    CHECK (
                        devices_observed IS NULL
                        OR devices_observed >= 0
                    ),

                error_message TEXT,

                initiated_by INTEGER,

                FOREIGN KEY (initiated_by)
                    REFERENCES administrators(id)
                    ON DELETE RESTRICT,

                CHECK (
                    (status = 'running'
                        AND finished_at IS NULL
                        AND devices_observed IS NULL)
                    OR
                    (status = 'success'
                        AND finished_at IS NOT NULL
                        AND devices_observed IS NOT NULL
                        AND error_message IS NULL)
                    OR
                    (status = 'failed'
                        AND finished_at IS NOT NULL
                        AND devices_observed IS NULL)
                )
            )
        """)

        cursor.execute("""
            CREATE INDEX IF NOT EXISTS
            idx_scan_runs_started_at
            ON scan_runs(started_at)
        """)

        cursor.execute("""
            CREATE INDEX IF NOT EXISTS
            idx_scan_runs_status
            ON scan_runs(status, started_at)
        """)

        connection.commit()

        print("Scan history migration completed successfully.")

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


def start_scan_run(source, initiated_by=None):
    """
    Record the beginning of a manual or scheduled scan.
    Prevent overlapping scans across all application processes.
    Returns the new scan-run ID.
    """

    if source not in ("manual", "scheduled"):
        raise ValueError("Invalid scan source.")

    if initiated_by is not None:
        if (
            not isinstance(initiated_by, int)
            or isinstance(initiated_by, bool)
            or initiated_by <= 0
        ):
            raise ValueError("Invalid administrator ID.")

    started_at = datetime.now(timezone.utc).isoformat(
        timespec="seconds"
    )

    connection = get_connection()

    try:
        cursor = connection.cursor()
        cursor.execute("BEGIN IMMEDIATE")

        active_scan = cursor.execute("""
            SELECT id, source
            FROM scan_runs
            WHERE status = 'running'
            ORDER BY id DESC
            LIMIT 1
        """).fetchone()

        if active_scan:
            raise RuntimeError(
                f"Scan {active_scan[0]} ({active_scan[1]}) is already running."
            )

        cursor.execute("""
            INSERT INTO scan_runs (
                source,
                status,
                started_at,
                initiated_by
            )
            VALUES (?, 'running', ?, ?)
        """, (
            source,
            started_at,
            initiated_by
        ))

        connection.commit()
        return cursor.lastrowid

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


def finish_scan_run(
    scan_run_id,
    status,
    devices_observed=None,
    error_message=None
):
    """
    Complete a running scan without confusing failures
    with successful scans that found zero devices.
    """

    if status not in ("success", "failed"):
        raise ValueError("Invalid final scan status.")

    if status == "success":
        if (
            not isinstance(devices_observed, int)
            or isinstance(devices_observed, bool)
            or devices_observed < 0
        ):
            raise ValueError(
                "A successful scan requires a non-negative device count."
            )

        error_message = None

    else:
        if devices_observed is not None:
            raise ValueError(
                "A failed scan cannot have a device count."
            )

        if error_message is not None:
            error_message = str(error_message)[:1000]

    finished_at = datetime.now(timezone.utc).isoformat(
        timespec="seconds"
    )

    connection = get_connection()

    try:
        cursor = connection.cursor()

        cursor.execute("""
            UPDATE scan_runs
            SET
                status = ?,
                finished_at = ?,
                devices_observed = ?,
                error_message = ?
            WHERE id = ?
              AND status = 'running'
        """, (
            status,
            finished_at,
            devices_observed,
            error_message,
            scan_run_id
        ))

        if cursor.rowcount != 1:
            raise ValueError(
                "Scan run does not exist or is already completed."
            )

        connection.commit()

        return True

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()
