"""
Secure administrator invitations and registration.

Invitation tokens are single-use. Only SHA-256 hashes are stored.
Account creation, invitation consumption and audit logging are atomic.
"""

import hashlib
import re
import secrets
import sqlite3

from datetime import datetime, timedelta, timezone
from werkzeug.security import generate_password_hash

from database.database import get_connection
from security.evidence_chain import append_chain_record


ALLOWED_INVITATION_MINUTES = (5, 10, 15, 30)


def _now():
    return datetime.now(timezone.utc)


def _timestamp(value):
    return value.isoformat(timespec="seconds")


def _audit(cursor, administrator_id, username, action, success,
           source_ip=None):
    timestamp = _timestamp(_now())
    cursor.execute("""
        INSERT INTO authentication_audit (
            administrator_id,
            username,
            action,
            success,
            timestamp,
            source_ip
        )
        VALUES (?, ?, ?, ?, ?, ?)
    """, (
        administrator_id,
        username,
        action,
        int(success),
        timestamp,
        source_ip
    ))

    append_chain_record(
        cursor,
        "ADMIN_AUTHENTICATION",
        cursor.lastrowid,
        {
            "administrator_id": administrator_id,
            "username": username,
            "action": action,
            "success": bool(success),
            "source_ip": source_ip,
        },
        timestamp,
    )


def create_administrator_invitation(
    creator_id,
    lifetime_minutes=10,
    source_ip=None
):
    """Create a single-use invitation for a new administrator."""

    if (
        not isinstance(creator_id, int)
        or isinstance(creator_id, bool)
        or creator_id <= 0
    ):
        raise ValueError("A valid administrator ID is required.")

    if lifetime_minutes not in ALLOWED_INVITATION_MINUTES:
        raise ValueError("Unsupported invitation expiry period.")

    token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(token.encode("ascii")).hexdigest()

    created = _now()
    expires = created + timedelta(minutes=lifetime_minutes)

    connection = get_connection()

    try:
        cursor = connection.cursor()
        cursor.execute("BEGIN IMMEDIATE")

        cursor.execute("""
            SELECT username, role
            FROM administrators
            WHERE id = ?
              AND is_active = 1
        """, (creator_id,))

        creator = cursor.fetchone()

        if creator is None:
            raise ValueError("Active administrator account not found.")

        if creator[1] != "OWNER":
            raise ValueError("Only the system Owner can issue invitations.")

        cursor.execute("""
            INSERT INTO administrator_invitations (
                token_hash,
                created_by,
                created_at,
                expires_at
            )
            VALUES (?, ?, ?, ?)
        """, (
            token_hash,
            creator_id,
            _timestamp(created),
            _timestamp(expires)
        ))

        _audit(
            cursor,
            creator_id,
            creator[0],
            "ADMIN_INVITATION_CREATED",
            True,
            source_ip
        )

        connection.commit()

        return {
            "token": token,
            "created_at": _timestamp(created),
            "expires_at": _timestamp(expires),
            "lifetime_minutes": lifetime_minutes
        }

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


def register_first_administrator(
    username,
    password,
    source_ip=None
):
    """Create the first full administrator on a fresh installation."""

    if (
        not isinstance(username, str)
        or not re.fullmatch(r"[A-Za-z0-9_.-]{3,32}", username)
    ):
        raise ValueError(
            "Username must contain 3–32 letters, numbers, dots, "
            "underscores or hyphens."
        )

    if (
        not isinstance(password, str)
        or not 12 <= len(password) <= 1024
    ):
        raise ValueError("Password must contain at least 12 characters.")

    password_hash = generate_password_hash(password)
    now = _timestamp(_now())
    connection = get_connection()

    try:
        cursor = connection.cursor()
        cursor.execute("BEGIN IMMEDIATE")

        count = cursor.execute("""
            SELECT COUNT(*)
            FROM administrators
        """).fetchone()[0]

        if count != 0:
            raise ValueError(
                "Initial administrator registration is already closed."
            )

        cursor.execute("""
            INSERT INTO administrators (
                username,
                password_hash,
                created_at,
                is_active,
                role
            )
            VALUES (?, ?, ?, 1, 'OWNER')
        """, (username, password_hash, now))

        administrator_id = cursor.lastrowid

        _audit(
            cursor,
            administrator_id,
            username,
            "INITIAL_ADMINISTRATOR_REGISTERED",
            True,
            source_ip
        )

        connection.commit()

        return {
            "administrator_id": administrator_id,
            "username": username
        }

    except sqlite3.IntegrityError as error:
        connection.rollback()
        raise ValueError(
            "Initial administrator registration could not be completed."
        ) from error

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


def register_administrator(
    invitation_token,
    username,
    password,
    source_ip=None
):
    """Atomically consume an invitation and create an administrator."""

    if (
        not isinstance(invitation_token, str)
        or not 32 <= len(invitation_token) <= 128
        or not invitation_token.isascii()
    ):
        raise ValueError("Invalid or expired administrator invitation.")

    if (
        not isinstance(username, str)
        or not re.fullmatch(r"[A-Za-z0-9_.-]{3,32}", username)
    ):
        raise ValueError(
            "Username must contain 3–32 letters, numbers, dots, "
            "underscores or hyphens."
        )

    if (
        not isinstance(password, str)
        or not 12 <= len(password) <= 1024
    ):
        raise ValueError("Password must contain at least 12 characters.")

    password_hash = generate_password_hash(password)
    token_hash = hashlib.sha256(
        invitation_token.encode("ascii")
    ).hexdigest()

    now = _timestamp(_now())
    connection = get_connection()

    try:
        cursor = connection.cursor()
        cursor.execute("BEGIN IMMEDIATE")

        cursor.execute("""
            SELECT
                invitation.created_by,
                administrator.username,
                administrator.is_active,
                administrator.role
            FROM administrator_invitations AS invitation
            JOIN administrators AS administrator
              ON administrator.id = invitation.created_by
            WHERE invitation.token_hash = ?
              AND invitation.consumed_at IS NULL
              AND invitation.expires_at > ?
        """, (token_hash, now))

        invitation = cursor.fetchone()

        if (
            invitation is None
            or invitation[2] != 1
            or invitation[3] != "OWNER"
        ):
            raise ValueError(
                "Invalid, expired or unavailable Viewer invitation."
            )

        creator_id, creator_username, _, _ = invitation

        cursor.execute("""
            INSERT INTO administrators (
                username,
                password_hash,
                created_at,
                is_active,
                role
            )
            VALUES (?, ?, ?, 1, 'VIEWER')
        """, (username, password_hash, now))

        new_administrator_id = cursor.lastrowid

        cursor.execute("""
            UPDATE administrator_invitations
            SET consumed_at = ?,
                consumed_by = ?
            WHERE token_hash = ?
              AND consumed_at IS NULL
              AND expires_at > ?
        """, (
            now,
            new_administrator_id,
            token_hash,
            now
        ))

        if cursor.rowcount != 1:
            raise ValueError("Invitation could not be consumed.")

        _audit(
            cursor,
            new_administrator_id,
            username,
            "ADMIN_REGISTERED",
            True,
            source_ip
        )

        connection.commit()

        return {
            "administrator_id": new_administrator_id,
            "username": username
        }

    except sqlite3.IntegrityError as error:
        connection.rollback()

        if "administrators.username" in str(error).lower():
            raise ValueError("That username is already registered.") from error

        raise ValueError(
            "Administrator registration could not be completed."
        ) from error

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


def deactivate_administrator(
    actor_id,
    target_id,
    source_ip=None
):
    """
    Deactivate another administrator safely.

    Prevents self-deactivation and removal of the last active
    administrator. The update and audit record are atomic.
    """

    if (
        not isinstance(actor_id, int)
        or isinstance(actor_id, bool)
        or actor_id <= 0
        or not isinstance(target_id, int)
        or isinstance(target_id, bool)
        or target_id <= 0
    ):
        raise ValueError("Valid administrator IDs are required.")

    if actor_id == target_id:
        raise ValueError("You cannot deactivate your own account.")

    connection = get_connection()

    try:
        cursor = connection.cursor()
        cursor.execute("BEGIN IMMEDIATE")

        cursor.execute("""
            SELECT username, role
            FROM administrators
            WHERE id = ?
              AND is_active = 1
        """, (actor_id,))
        actor = cursor.fetchone()

        if actor is None:
            raise ValueError("Your administrator account is not active.")

        if actor[1] != "OWNER":
            raise ValueError("Only the system Owner can manage accounts.")

        cursor.execute("""
            SELECT username, is_active, role
            FROM administrators
            WHERE id = ?
        """, (target_id,))
        target = cursor.fetchone()

        if target is None:
            raise ValueError("Administrator account not found.")

        if target[2] == "OWNER":
            raise ValueError("The system Owner account cannot be deactivated.")

        if target[1] != 1:
            raise ValueError("This administrator is already inactive.")

        cursor.execute("""
            SELECT COUNT(*)
            FROM administrators
            WHERE is_active = 1
        """)
        active_count = cursor.fetchone()[0]

        if active_count <= 1:
            raise ValueError(
                "The last active administrator cannot be deactivated."
            )

        cursor.execute("""
            UPDATE administrators
            SET is_active = 0
            WHERE id = ?
              AND is_active = 1
        """, (target_id,))

        if cursor.rowcount != 1:
            raise ValueError("Administrator deactivation was unsuccessful.")

        _audit(
            cursor,
            target_id,
            target[0],
            "ADMIN_DEACTIVATED",
            True,
            source_ip
        )

        connection.commit()

        return {
            "administrator_id": target_id,
            "username": target[0],
            "deactivated": True
        }

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


def reactivate_administrator(actor_id, target_id, source_ip=None):
    """Reactivate a previously deactivated administrator safely."""

    for value in (actor_id, target_id):
        if (
            not isinstance(value, int)
            or isinstance(value, bool)
            or value <= 0
        ):
            raise ValueError("Valid administrator IDs are required.")

    if actor_id == target_id:
        raise ValueError("You cannot reactivate your own account.")

    connection = get_connection()

    try:
        cursor = connection.cursor()
        cursor.execute("BEGIN IMMEDIATE")

        cursor.execute("""
            SELECT username, role
            FROM administrators
            WHERE id = ? AND is_active = 1
        """, (actor_id,))
        actor = cursor.fetchone()

        if actor is None:
            raise ValueError("Your administrator account is not active.")

        if actor[1] != "OWNER":
            raise ValueError("Only the system Owner can manage accounts.")

        cursor.execute("""
            SELECT username, is_active, role
            FROM administrators
            WHERE id = ?
        """, (target_id,))
        target = cursor.fetchone()

        if target is None:
            raise ValueError("Administrator account not found.")

        if target[2] == "OWNER":
            raise ValueError("The system Owner account cannot be managed here.")

        if target[1] == 1:
            raise ValueError("This administrator account is already active.")

        cursor.execute("""
            UPDATE administrators
            SET is_active = 1
            WHERE id = ? AND is_active = 0
        """, (target_id,))

        if cursor.rowcount != 1:
            raise ValueError("Administrator reactivation was unsuccessful.")

        _audit(
            cursor,
            target_id,
            target[0],
            "ADMIN_REACTIVATED",
            True,
            source_ip
        )

        connection.commit()

        return {
            "administrator_id": target_id,
            "username": target[0],
            "reactivated": True
        }

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()
