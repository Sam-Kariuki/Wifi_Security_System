"""Persistent cross-platform scheduler configuration and lease."""

from datetime import datetime, timedelta, timezone

from database.database import get_connection


ALLOWED_INTERVALS = (5, 15, 30)


def _now():
    return datetime.now(timezone.utc)


def _stamp(value):
    return value.isoformat(timespec="seconds")


def ensure_scheduler_schema():
    connection = get_connection()
    try:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS scheduler_settings (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                enabled INTEGER NOT NULL DEFAULT 0
                    CHECK (enabled IN (0, 1)),
                interval_minutes INTEGER NOT NULL DEFAULT 15
                    CHECK (interval_minutes IN (5, 15, 30)),
                updated_at TEXT NOT NULL,
                updated_by INTEGER
            )
        """)
        connection.execute("""
            INSERT OR IGNORE INTO scheduler_settings (
                id, enabled, interval_minutes, updated_at
            ) VALUES (1, 0, 15, ?)
        """, (_stamp(_now()),))
        connection.execute("""
            CREATE TABLE IF NOT EXISTS scheduler_process_lease (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                owner_token TEXT NOT NULL,
                lease_until TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
        """)
        connection.commit()
    finally:
        connection.close()


def get_scheduler_settings():
    ensure_scheduler_schema()
    connection = get_connection()
    try:
        row = connection.execute("""
            SELECT enabled, interval_minutes, updated_at, updated_by
            FROM scheduler_settings
            WHERE id = 1
        """).fetchone()
        return {
            "enabled": bool(row[0]),
            "interval_minutes": int(row[1]),
            "updated_at": row[2],
            "updated_by": row[3],
        }
    finally:
        connection.close()


def save_scheduler_settings(enabled, interval_minutes, administrator_id):
    if interval_minutes not in ALLOWED_INTERVALS:
        raise ValueError("Interval must be 5, 15, or 30 minutes.")
    if not isinstance(administrator_id, int) or administrator_id <= 0:
        raise ValueError("Invalid administrator.")

    ensure_scheduler_schema()
    connection = get_connection()
    try:
        connection.execute("""
            UPDATE scheduler_settings
            SET enabled = ?, interval_minutes = ?,
                updated_at = ?, updated_by = ?
            WHERE id = 1
        """, (
            1 if enabled else 0,
            interval_minutes,
            _stamp(_now()),
            administrator_id,
        ))
        connection.commit()
    finally:
        connection.close()


def claim_or_refresh_scheduler_lease(owner_token, lease_seconds=30):
    """Atomically acquire or refresh the single scheduler-process lease."""
    now = _now()
    connection = get_connection()
    try:
        connection.execute("BEGIN IMMEDIATE")
        row = connection.execute("""
            SELECT owner_token, lease_until
            FROM scheduler_process_lease
            WHERE id = 1
        """).fetchone()

        if row:
            lease_until = datetime.fromisoformat(row[1])
            if row[0] != owner_token and lease_until > now:
                connection.rollback()
                return False

        connection.execute("""
            INSERT INTO scheduler_process_lease (
                id, owner_token, lease_until, updated_at
            ) VALUES (1, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                owner_token = excluded.owner_token,
                lease_until = excluded.lease_until,
                updated_at = excluded.updated_at
        """, (
            owner_token,
            _stamp(now + timedelta(seconds=lease_seconds)),
            _stamp(now),
        ))
        connection.commit()
        return True
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def release_scheduler_lease(owner_token):
    connection = get_connection()
    try:
        connection.execute("""
            DELETE FROM scheduler_process_lease
            WHERE id = 1 AND owner_token = ?
        """, (owner_token,))
        connection.commit()
    finally:
        connection.close()
