"""
Persistent cryptographic device identity.

Uses Ed25519 challenge-response authentication.
Private keys must remain on their respective endpoints.

Network metadata is recorded as supporting evidence only.
It is never used to authenticate a device.
"""

import base64
import hashlib
import hmac
import json
import re
import secrets
import sqlite3
import uuid

from datetime import datetime, timedelta, timezone

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PublicKey
)

from database.database import get_connection


DOMAIN = "WIFI-SECURITY-DEVICE-AUTH-V1"
DEFAULT_CHALLENGE_SECONDS = 120
MAX_CHALLENGE_SECONDS = 300


def _now():
    return datetime.now(timezone.utc)


def _timestamp(value=None):
    value = value or _now()
    return value.isoformat(timespec="seconds")


def assess_mac_identity_conflict(mac_address, freshness_seconds=None):
    """
    Identify a MAC address associated with multiple ACTIVE
    cryptographic identities in recent successful authentication history.

    This is an investigation indicator, not proof of spoofing.
    It does not authenticate or authorize the current observation.
    """
    if freshness_seconds is None:
        import os
        try:
            freshness_seconds = int(
                os.environ.get(
                    "WIFI_SECURITY_IDENTITY_FRESHNESS_SECONDS",
                    "600"
                )
            )
        except (TypeError, ValueError):
            raise ValueError("Invalid identity freshness setting.")

    if (
        not isinstance(freshness_seconds, int)
        or isinstance(freshness_seconds, bool)
        or not 60 <= freshness_seconds <= 86400
    ):
        raise ValueError(
            "Identity freshness must be between 60 and 86400 seconds."
        )

    if (
        not isinstance(freshness_seconds, int)
        or isinstance(freshness_seconds, bool)
        or not 60 <= freshness_seconds <= 86400
    ):
        raise ValueError(
            "Identity freshness must be between 60 and 86400 seconds."
        )

    normalized_mac = str(mac_address).strip().upper().replace(":", "-")

    if not re.fullmatch(r"(?:[0-9A-F]{2}-){5}[0-9A-F]{2}", normalized_mac):
        raise ValueError("Invalid MAC address.")

    cutoff = (
        _now() - timedelta(seconds=freshness_seconds)
    ).isoformat(timespec="seconds")

    connection = get_connection()

    try:
        cursor = connection.cursor()
        cursor.execute("""
            SELECT
                i.identity_id,
                i.device_name,
                MAX(h.verified_at) AS latest_verified_at
            FROM device_identities AS i
            JOIN device_connection_history AS h
                ON h.identity_id = i.identity_id
            WHERE i.status = 'ACTIVE'
              AND h.verified_at >= ?
              AND UPPER(REPLACE(h.mac_address, ':', '-')) = ?
            GROUP BY i.identity_id, i.device_name
            ORDER BY latest_verified_at DESC
        """, (cutoff, normalized_mac))

        rows = cursor.fetchall()
        identities = [
            {
                "identity_id": row[0],
                "device_name": row[1],
                "verified_at": row[2],
            }
            for row in rows
        ]

        conflict = len(identities) >= 2

        return {
            "conflict": conflict,
            "assessment": (
                "POSSIBLE_MAC_IDENTITY_CONFLICT"
                if conflict else "NO_MAC_IDENTITY_CONFLICT"
            ),
            "mac_address": normalized_mac,
            "identity_count": len(identities),
            "identities": identities,
            "identity_ids": [
                item["identity_id"] for item in identities
            ],
            "freshness_seconds": freshness_seconds,
        }

    finally:
        connection.close()


def assess_discovered_device(ip_address, mac_address, freshness_seconds=None):
    """
    Compare a discovered MAC address with recent successful
    authentication history for an ACTIVE Ed25519 endpoint identity.
    Use the discovered IP separately to identify possible MAC changes.

    A matching authenticated MAC is supporting historical
    correlation only. It does not authenticate the current ARP
    observation or grant administrator authorization.
    A changed MAC at the same recently authenticated IP is
    only a review indicator, never proof of endpoint identity.
    """
    import os

    if freshness_seconds is None:
        try:
            freshness_seconds = int(
                os.environ.get(
                    "WIFI_SECURITY_IDENTITY_FRESHNESS_SECONDS",
                    "600"
                )
            )
        except (TypeError, ValueError):
            raise ValueError("Invalid identity freshness setting.")

    if (
        not isinstance(freshness_seconds, int)
        or isinstance(freshness_seconds, bool)
        or not 60 <= freshness_seconds <= 86400
    ):
        raise ValueError(
            "Identity freshness must be between 60 and 86400 seconds."
        )

    mac_address = mac_address.strip().upper().replace(":", "-")
    cutoff = (
        _now() - timedelta(seconds=freshness_seconds)
    ).isoformat(timespec="seconds")

    connection = get_connection()

    try:
        cursor = connection.cursor()

        cursor.execute("""
            SELECT
                i.identity_id,
                i.device_name,
                h.ip_address,
                h.mac_address,
                h.hostname,
                h.verified_at
            FROM device_identities AS i
            JOIN device_connection_history AS h
                ON h.identity_id = i.identity_id
            WHERE i.status = 'ACTIVE'
              AND h.verified_at >= ?
              AND UPPER(REPLACE(COALESCE(h.mac_address, ''), ':', '-')) = ?
            ORDER BY h.verified_at DESC
            LIMIT 1
        """, (cutoff, mac_address))

        match = cursor.fetchone()

        if match:
            return {
                "assessment": "RECENT_IDENTITY_MATCH",
                "identity_id": match[0],
                "device_name": match[1],
                "verified_at": match[5],
                "previous_mac": match[3],
            }

        # Same IP with a different recently authenticated MAC is
        # deliberately treated as a review indicator only.
        cursor.execute("""
            SELECT DISTINCT
                i.identity_id,
                i.device_name,
                h.mac_address,
                h.verified_at
            FROM device_identities AS i
            JOIN device_connection_history AS h
                ON h.identity_id = i.identity_id
            WHERE i.status = 'ACTIVE'
              AND h.verified_at >= ?
              AND h.ip_address = ?
              AND h.mac_address IS NOT NULL
            ORDER BY h.verified_at DESC
        """, (cutoff, ip_address))

        candidates = cursor.fetchall()

        identities = {row[0] for row in candidates}

        if len(identities) == 1 and candidates:
            candidate = candidates[0]
            previous_mac = (
                candidate[2].strip().upper().replace(":", "-")
            )

            if previous_mac != mac_address:
                return {
                    "assessment": "POSSIBLE_MAC_CHANGE",
                    "identity_id": candidate[0],
                    "device_name": candidate[1],
                    "verified_at": candidate[3],
                    "previous_mac": previous_mac,
                }

        return {
            "assessment": "NONE",
            "identity_id": None,
            "device_name": None,
            "verified_at": None,
            "previous_mac": None,
        }

    finally:
        connection.close()


def _audit(cursor, identity_id, action, actor_type,
           actor_id=None, details=None):
    timestamp = _timestamp()
    details_json = json.dumps(details or {}, sort_keys=True)

    cursor.execute("""
        INSERT INTO device_identity_audit (
            identity_id, action, actor_type,
            actor_id, details, timestamp
        ) VALUES (?, ?, ?, ?, ?, ?)
    """, (
        identity_id,
        action,
        actor_type,
        actor_id,
        details_json,
        timestamp
    ))

    from security.evidence_chain import append_chain_record

    append_chain_record(
        cursor,
        "DEVICE_IDENTITY",
        cursor.lastrowid,
        {
            "identity_id": identity_id,
            "action": action,
            "actor_type": actor_type,
            "actor_id": actor_id,
            "details": details or {},
        },
        timestamp,
    )


def _signed_message(identity_id, challenge_id, challenge):
    """
    Construct the exact domain-separated message signed by an endpoint.
    """
    if not isinstance(challenge, bytes) or len(challenge) != 32:
        raise ValueError("Challenge must contain exactly 32 bytes.")

    payload = {
        "domain": DOMAIN,
        "identity_id": identity_id,
        "challenge_id": challenge_id,
        "challenge": base64.b64encode(challenge).decode("ascii")
    }

    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":")
    ).encode("utf-8")


def register_pending_device(public_key, device_name, actor_id=None):
    """
    Register an endpoint public key as PENDING.

    The administrator must approve the identity before authentication.
    The private key is never accepted or stored by this function.
    """
    if not isinstance(public_key, bytes) or len(public_key) != 32:
        raise ValueError("Ed25519 public key must be exactly 32 bytes.")

    if not isinstance(device_name, str):
        raise ValueError("Device name must be text.")

    device_name = device_name.strip()

    if not device_name or len(device_name) > 100:
        raise ValueError("Device name must contain 1-100 characters.")

    # Validate that the supplied bytes form an Ed25519 public key.
    Ed25519PublicKey.from_public_bytes(public_key)

    fingerprint = hashlib.sha256(public_key).hexdigest()
    identity_id = "DEV-" + uuid.uuid4().hex[:12].upper()

    connection = get_connection()

    try:
        cursor = connection.cursor()
        cursor.execute("BEGIN IMMEDIATE")

        cursor.execute("""
            INSERT INTO device_identities (
                identity_id, public_key, key_fingerprint,
                device_name, status, created_at
            ) VALUES (?, ?, ?, ?, 'PENDING', ?)
        """, (
            identity_id,
            public_key,
            fingerprint,
            device_name,
            _timestamp()
        ))

        _audit(
            cursor,
            identity_id,
            "IDENTITY_REGISTERED",
            "SYSTEM",
            actor_id,
            {"status": "PENDING", "fingerprint": fingerprint}
        )

        connection.commit()

        return {
            "identity_id": identity_id,
            "fingerprint": fingerprint,
            "status": "PENDING"
        }

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


def set_identity_status(identity_id, new_status, actor_id):
    """
    Change identity status with an auditable administrator action.

    REVOKED is terminal and cannot be reactivated.
    """
    allowed = {"ACTIVE", "SUSPENDED", "REVOKED"}

    if new_status not in allowed:
        raise ValueError("Unsupported identity status.")

    if (
        not isinstance(actor_id, int)
        or isinstance(actor_id, bool)
        or actor_id <= 0
    ):
        raise ValueError("A valid administrator actor ID is required.")

    connection = get_connection()

    try:
        cursor = connection.cursor()
        cursor.execute("BEGIN IMMEDIATE")

        # Enforce administrator authorization at the function level.
        # Keep this check inside the transaction to avoid a status-change
        # race with administrator deactivation.
        cursor.execute("""
            SELECT id
            FROM administrators
            WHERE id = ?
              AND is_active = 1
        """, (actor_id,))

        if cursor.fetchone() is None:
            raise ValueError("Active administrator account not found.")

        cursor.execute("""
            SELECT status
            FROM device_identities
            WHERE identity_id = ?
        """, (identity_id,))

        row = cursor.fetchone()

        if row is None:
            raise ValueError("Device identity not found.")

        old_status = row[0]

        if old_status == "REVOKED":
            raise ValueError("A revoked identity cannot be reactivated.")

        if old_status == "PENDING" and new_status != "ACTIVE":
            raise ValueError("Approve a pending identity before changing it.")

        if old_status == "ACTIVE" and new_status not in {
            "SUSPENDED", "REVOKED"
        }:
            raise ValueError("Invalid status transition.")

        if old_status == "SUSPENDED" and new_status not in {
            "ACTIVE", "REVOKED"
        }:
            raise ValueError("Invalid status transition.")

        revoked_at = (
            _timestamp() if new_status == "REVOKED" else None
        )

        cursor.execute("""
            UPDATE device_identities
            SET status = ?,
                revoked_at = COALESCE(?, revoked_at)
            WHERE identity_id = ?
        """, (new_status, revoked_at, identity_id))

        _audit(
            cursor,
            identity_id,
            "IDENTITY_STATUS_CHANGED",
            "ADMINISTRATOR",
            str(actor_id),
            {"previous_status": old_status, "new_status": new_status}
        )

        connection.commit()
        return True

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


def issue_authentication_challenge(identity_id, lifetime_seconds=120):
    """
    Issue a cryptographically random, short-lived, single-use challenge.

    Returns the challenge and exact message the endpoint must sign.
    Only ACTIVE identities can receive challenges.
    """
    if not isinstance(lifetime_seconds, int):
        raise ValueError("Challenge lifetime must be an integer.")

    if not 1 <= lifetime_seconds <= MAX_CHALLENGE_SECONDS:
        raise ValueError("Challenge lifetime is outside the permitted range.")

    challenge = secrets.token_bytes(32)
    challenge_id = "CH-" + uuid.uuid4().hex.upper()
    challenge_hash = hashlib.sha256(challenge).hexdigest()

    issued = _now()
    expires = issued + timedelta(seconds=lifetime_seconds)

    connection = get_connection()

    try:
        cursor = connection.cursor()
        cursor.execute("BEGIN IMMEDIATE")

        cursor.execute("""
            SELECT status
            FROM device_identities
            WHERE identity_id = ?
        """, (identity_id,))

        row = cursor.fetchone()

        if row is None or row[0] != "ACTIVE":
            raise ValueError("Identity is not eligible for authentication.")

        cursor.execute("""
            INSERT INTO device_identity_challenges (
                challenge_id, identity_id, challenge_hash,
                issued_at, expires_at
            ) VALUES (?, ?, ?, ?, ?)
        """, (
            challenge_id,
            identity_id,
            challenge_hash,
            _timestamp(issued),
            _timestamp(expires)
        ))

        _audit(
            cursor,
            identity_id,
            "AUTHENTICATION_CHALLENGE_ISSUED",
            "SYSTEM",
            details={"challenge_id": challenge_id}
        )

        connection.commit()

        message = _signed_message(
            identity_id, challenge_id, challenge
        )

        return {
            "identity_id": identity_id,
            "challenge_id": challenge_id,
            "challenge": base64.b64encode(challenge).decode("ascii"),
            "signed_message": base64.b64encode(message).decode("ascii"),
            "issued_at": _timestamp(issued),
            "expires_at": _timestamp(expires)
        }

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


def verify_authentication(
    identity_id,
    challenge_id,
    challenge,
    signature,
    metadata=None
):
    """
    Verify an endpoint's Ed25519 signature.

    Successful verification consumes the challenge and records connection
    history atomically. Failed verification never authorizes the endpoint.
    """
    if not isinstance(challenge, bytes) or len(challenge) != 32:
        raise ValueError("Invalid challenge.")

    if not isinstance(signature, bytes) or len(signature) != 64:
        raise ValueError("Invalid Ed25519 signature.")

    if metadata is None:
        metadata = {}

    if not isinstance(metadata, dict):
        raise ValueError("Metadata must be a dictionary.")

    allowed_fields = {
        "ip_address", "mac_address", "hostname",
        "os_name", "os_version"
    }

    if set(metadata) - allowed_fields:
        raise ValueError("Unsupported metadata field.")

    clean = {}

    for field in allowed_fields:
        value = metadata.get(field)

        if value is not None:
            if not isinstance(value, str) or len(value) > 255:
                raise ValueError("Invalid metadata value.")
            clean[field] = value.strip()

    if clean.get("mac_address"):
        clean["mac_address"] = clean["mac_address"].upper()

    challenge_hash = hashlib.sha256(challenge).hexdigest()
    connection = get_connection()

    try:
        cursor = connection.cursor()
        cursor.execute("BEGIN IMMEDIATE")

        cursor.execute("""
            SELECT
                c.challenge_hash,
                c.expires_at,
                c.consumed_at,
                i.public_key,
                i.status
            FROM device_identity_challenges AS c
            JOIN device_identities AS i
                ON i.identity_id = c.identity_id
            WHERE c.challenge_id = ?
              AND c.identity_id = ?
        """, (challenge_id, identity_id))

        row = cursor.fetchone()

        if row is None:
            raise ValueError("Challenge not found.")

        stored_hash, expires_at, consumed_at, public_key, status = row

        if status != "ACTIVE":
            raise ValueError("Identity is not active.")

        if consumed_at is not None:
            raise ValueError("Challenge has already been consumed.")

        if not hmac.compare_digest(stored_hash, challenge_hash):
            raise ValueError("Challenge does not match.")

        expiry = datetime.fromisoformat(expires_at)

        if _now() >= expiry:
            raise ValueError("Challenge has expired.")

        message = _signed_message(
            identity_id, challenge_id, challenge
        )

        try:
            public = Ed25519PublicKey.from_public_bytes(public_key)
            public.verify(signature, message)
        except (InvalidSignature, ValueError):
            raise ValueError("Cryptographic signature verification failed.")

        verified_at = _timestamp()

        cursor.execute("""
            UPDATE device_identity_challenges
            SET consumed_at = ?
            WHERE challenge_id = ?
              AND consumed_at IS NULL
        """, (verified_at, challenge_id))

        if cursor.rowcount != 1:
            raise ValueError("Challenge has already been consumed.")

        cursor.execute("""
            INSERT INTO device_connection_history (
                identity_id, ip_address, mac_address,
                hostname, os_name, os_version,
                verified_at, challenge_id, metadata_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            identity_id,
            clean.get("ip_address"),
            clean.get("mac_address"),
            clean.get("hostname"),
            clean.get("os_name"),
            clean.get("os_version"),
            verified_at,
            challenge_id,
            json.dumps(clean, sort_keys=True)
        ))

        cursor.execute("""
            UPDATE device_identities
            SET last_verified_at = ?
            WHERE identity_id = ?
        """, (verified_at, identity_id))

        # Store supporting identifiers only after cryptographic proof.
        for identifier_type, field in (
            ("MAC", "mac_address"),
            ("HOSTNAME", "hostname")
        ):
            value = clean.get(field)

            if value:
                cursor.execute("""
                    INSERT INTO device_identifiers (
                        identity_id, identifier_type,
                        identifier_value, first_seen, last_seen
                    ) VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT (
                        identity_id, identifier_type, identifier_value
                    )
                    DO UPDATE SET last_seen = excluded.last_seen
                """, (
                    identity_id,
                    identifier_type,
                    value,
                    verified_at,
                    verified_at
                ))

        _audit(
            cursor,
            identity_id,
            "DEVICE_AUTHENTICATION_SUCCEEDED",
            "DEVICE",
            identity_id,
            {
                "challenge_id": challenge_id,
                "metadata_recorded": sorted(clean.keys())
            }
        )

        connection.commit()

        return {
            "authenticated": True,
            "identity_id": identity_id,
            "verified_at": verified_at
        }

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


# ============================================================
# SECURE DEVICE ENROLLMENT INVITATIONS
# ============================================================

DEFAULT_INVITATION_MINUTES = 10
MAX_INVITATION_MINUTES = 60


def create_enrollment_invitation(administrator_id, lifetime_minutes=10):
    """
    Create a one-time enrollment invitation.

    The plaintext token is returned once and never stored.
    Only its SHA-256 hash is persisted.

    Invitation creation is attributed to an active administrator.
    """

    if (
        not isinstance(administrator_id, int)
        or isinstance(administrator_id, bool)
        or administrator_id <= 0
    ):
        raise ValueError("A valid administrator ID is required.")

    if (
        not isinstance(lifetime_minutes, int)
        or isinstance(lifetime_minutes, bool)
        or not 1 <= lifetime_minutes <= MAX_INVITATION_MINUTES
    ):
        raise ValueError(
            "Invitation lifetime must be between 1 and 60 minutes."
        )

    token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(token.encode("ascii")).hexdigest()

    created = _now()
    expires = created + timedelta(minutes=lifetime_minutes)

    connection = get_connection()

    try:
        cursor = connection.cursor()
        cursor.execute("BEGIN IMMEDIATE")

        cursor.execute("""
            SELECT id
            FROM administrators
            WHERE id = ?
              AND is_active = 1
        """, (administrator_id,))

        if cursor.fetchone() is None:
            raise ValueError("Active administrator account not found.")

        cursor.execute("""
            INSERT INTO device_enrollment_invitations (
                token_hash,
                created_by,
                created_at,
                expires_at
            ) VALUES (?, ?, ?, ?)
        """, (
            token_hash,
            administrator_id,
            _timestamp(created),
            _timestamp(expires)
        ))

        _audit(
            cursor,
            None,
            "ENROLLMENT_INVITATION_CREATED",
            "ADMINISTRATOR",
            str(administrator_id),
            {
                "expires_at": _timestamp(expires),
                "lifetime_minutes": lifetime_minutes
            }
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


def enroll_device_with_invitation(
    invitation_token,
    public_key,
    device_name
):
    """
    Atomically consume an invitation and register a PENDING identity.

    The endpoint submits only its public key.
    Private keys must remain on the endpoint.

    Invitation validation, consumption, identity registration and
    forensic auditing occur in one SQLite transaction.
    """

    if (
        not isinstance(invitation_token, str)
        or not 32 <= len(invitation_token) <= 128
        or not invitation_token.isascii()
    ):
        raise ValueError("Invalid enrollment invitation.")

    if not isinstance(public_key, bytes) or len(public_key) != 32:
        raise ValueError("Ed25519 public key must be exactly 32 bytes.")

    if not isinstance(device_name, str):
        raise ValueError("Device name must be text.")

    device_name = device_name.strip()

    if not device_name or len(device_name) > 100:
        raise ValueError("Device name must contain 1-100 characters.")

    # Validate the Ed25519 public-key format before opening a transaction.
    Ed25519PublicKey.from_public_bytes(public_key)

    token_hash = hashlib.sha256(
        invitation_token.encode("ascii")
    ).hexdigest()

    fingerprint = hashlib.sha256(public_key).hexdigest()
    identity_id = "DEV-" + uuid.uuid4().hex[:12].upper()

    connection = get_connection()

    try:
        cursor = connection.cursor()
        cursor.execute("BEGIN IMMEDIATE")

        cursor.execute("""
            SELECT
                invitation.created_by,
                invitation.expires_at,
                invitation.consumed_at,
                administrator.is_active
            FROM device_enrollment_invitations AS invitation
            JOIN administrators AS administrator
                ON administrator.id = invitation.created_by
            WHERE invitation.token_hash = ?
        """, (token_hash,))

        invitation = cursor.fetchone()

        if invitation is None:
            raise ValueError("Invalid enrollment invitation.")

        creator_id, expires_at, consumed_at, administrator_active = invitation

        if consumed_at is not None:
            raise ValueError("Enrollment invitation has already been used.")

        if administrator_active != 1:
            raise ValueError("Invitation creator is no longer active.")

        expiry = datetime.fromisoformat(expires_at)

        if _now() >= expiry:
            raise ValueError("Enrollment invitation has expired.")

        # Register the identity as PENDING.
        cursor.execute("""
            INSERT INTO device_identities (
                identity_id,
                public_key,
                key_fingerprint,
                device_name,
                status,
                created_at
            ) VALUES (?, ?, ?, ?, 'PENDING', ?)
        """, (
            identity_id,
            public_key,
            fingerprint,
            device_name,
            _timestamp()
        ))

        # Consume the invitation in the same transaction.
        consumed_at = _timestamp()

        cursor.execute("""
            UPDATE device_enrollment_invitations
            SET consumed_at = ?,
                consumed_identity_id = ?
            WHERE token_hash = ?
              AND consumed_at IS NULL
        """, (
            consumed_at,
            identity_id,
            token_hash
        ))

        if cursor.rowcount != 1:
            raise ValueError("Enrollment invitation could not be consumed.")

        _audit(
            cursor,
            identity_id,
            "IDENTITY_REGISTERED",
            "SYSTEM",
            str(creator_id),
            {
                "status": "PENDING",
                "fingerprint": fingerprint,
                "enrollment_method": "ONE_TIME_INVITATION"
            }
        )

        _audit(
            cursor,
            identity_id,
            "ENROLLMENT_INVITATION_CONSUMED",
            "SYSTEM",
            str(creator_id),
            {
                "status": "PENDING",
                "administrator_id": creator_id
            }
        )

        connection.commit()

        return {
            "identity_id": identity_id,
            "fingerprint": fingerprint,
            "status": "PENDING"
        }

    except sqlite3.IntegrityError as error:
        connection.rollback()

        message = str(error).lower()

        if (
            "public_key" in message
            or "key_fingerprint" in message
            or "unique constraint failed: device_identities" in message
        ):
            raise ValueError(
                "This endpoint public key is already registered."
            ) from error

        raise

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


# ============================================================
# NUMERIC DEVICE ENROLLMENT CODES
# ============================================================

def create_enrollment_code(actor_id, lifetime_minutes=10):
    """Issue a one-time, administrator-authorized eight-digit code."""

    if (
        not isinstance(actor_id, int)
        or isinstance(actor_id, bool)
        or actor_id <= 0
    ):
        raise ValueError("A valid administrator ID is required.")

    if lifetime_minutes not in (5, 10, 15, 30):
        raise ValueError("Unsupported enrollment-code lifetime.")

    now = _now()
    created_at = _timestamp(now)
    expires_at = _timestamp(
        now + timedelta(minutes=lifetime_minutes)
    )

    connection = get_connection()

    try:
        cursor = connection.cursor()
        cursor.execute("BEGIN IMMEDIATE")

        cursor.execute("""
            SELECT id FROM administrators
            WHERE id = ? AND is_active = 1
        """, (actor_id,))

        if cursor.fetchone() is None:
            raise ValueError("Active administrator account not found.")

        for _ in range(10):
            code = f"{secrets.randbelow(100_000_000):08d}"
            code_hash = hashlib.sha256(code.encode("ascii")).hexdigest()

            cursor.execute("""
                INSERT OR IGNORE INTO device_enrollment_codes (
                    code_hash, created_by, created_at, expires_at
                ) VALUES (?, ?, ?, ?)
            """, (code_hash, actor_id, created_at, expires_at))

            if cursor.rowcount == 1:
                break
        else:
            raise RuntimeError("Could not generate a unique enrollment code.")

        _audit(
            cursor,
            None,
            "ENROLLMENT_CODE_ISSUED",
            "ADMINISTRATOR",
            str(actor_id),
            {"expires_at": expires_at}
        )

        connection.commit()

        return {
            "code": code,
            "expires_at": expires_at,
            "lifetime_minutes": lifetime_minutes
        }

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


def enroll_device_with_code(
    enrollment_code,
    public_key,
    device_name,
    source_ip
):
    """
    Redeem a one-time numeric code and register an Ed25519 identity.

    Failed guesses are rate-limited per requesting source.
    Only the code hash is stored. New identities remain PENDING.
    """

    if (
        not isinstance(enrollment_code, str)
        or re.fullmatch(r"[0-9]{8}", enrollment_code) is None
    ):
        raise ValueError("Enrollment rejected.")

    if not isinstance(public_key, bytes) or len(public_key) != 32:
        raise ValueError("Invalid device public key.")

    if not isinstance(device_name, str):
        raise ValueError("Invalid device name.")

    device_name = device_name.strip()
    if not device_name or len(device_name) > 100:
        raise ValueError("Invalid device name.")

    if not isinstance(source_ip, str) or not source_ip.strip():
        raise ValueError("Enrollment rejected.")

    Ed25519PublicKey.from_public_bytes(public_key)

    now = _now()
    now_text = _timestamp(now)
    source_hash = hashlib.sha256(
        source_ip.strip().encode("utf-8")
    ).hexdigest()
    code_hash = hashlib.sha256(
        enrollment_code.encode("ascii")
    ).hexdigest()

    connection = get_connection()

    try:
        cursor = connection.cursor()
        cursor.execute("BEGIN IMMEDIATE")

        cursor.execute("""
            SELECT failed_attempts, window_started_at, locked_until
            FROM device_enrollment_code_attempts
            WHERE source_hash = ?
        """, (source_hash,))
        attempt = cursor.fetchone()

        if attempt and attempt[2]:
            if datetime.fromisoformat(attempt[2]) > now:
                connection.rollback()
                raise ValueError("Enrollment temporarily unavailable.")

        cursor.execute("""
            SELECT created_by, expires_at, consumed_at
            FROM device_enrollment_codes
            WHERE code_hash = ?
        """, (code_hash,))
        code_row = cursor.fetchone()

        valid_code = (
            code_row is not None
            and code_row[2] is None
            and datetime.fromisoformat(code_row[1]) > now
        )

        if not valid_code:
            if attempt is None:
                failures = 1
                window_start = now
            else:
                previous_start = datetime.fromisoformat(attempt[1])
                if now - previous_start >= timedelta(minutes=15):
                    failures = 1
                    window_start = now
                else:
                    failures = attempt[0] + 1
                    window_start = previous_start

            locked_until = (
                _timestamp(now + timedelta(minutes=15))
                if failures >= 5 else None
            )

            cursor.execute("""
                INSERT INTO device_enrollment_code_attempts (
                    source_hash, failed_attempts,
                    window_started_at, locked_until
                ) VALUES (?, ?, ?, ?)
                ON CONFLICT(source_hash) DO UPDATE SET
                    failed_attempts = excluded.failed_attempts,
                    window_started_at = excluded.window_started_at,
                    locked_until = excluded.locked_until
            """, (
                source_hash,
                failures,
                _timestamp(window_start),
                locked_until
            ))

            connection.commit()
            raise ValueError("Enrollment rejected.")

        fingerprint = hashlib.sha256(public_key).hexdigest()
        identity_id = "DEV-" + uuid.uuid4().hex[:12].upper()

        cursor.execute("""
            INSERT INTO device_identities (
                identity_id, public_key, key_fingerprint,
                device_name, status, created_at
            ) VALUES (?, ?, ?, ?, 'PENDING', ?)
        """, (
            identity_id,
            public_key,
            fingerprint,
            device_name,
            now_text
        ))

        cursor.execute("""
            UPDATE device_enrollment_codes
            SET consumed_at = ?, consumed_identity_id = ?
            WHERE code_hash = ?
              AND consumed_at IS NULL
              AND expires_at > ?
        """, (now_text, identity_id, code_hash, now_text))

        if cursor.rowcount != 1:
            raise ValueError("Enrollment rejected.")

        _audit(
            cursor,
            identity_id,
            "IDENTITY_REGISTERED",
            "SYSTEM",
            str(code_row[0]),
            {"status": "PENDING", "fingerprint": fingerprint,
             "enrollment_method": "NUMERIC_CODE"}
        )

        cursor.execute("""
            DELETE FROM device_enrollment_code_attempts
            WHERE source_hash = ?
        """, (source_hash,))

        connection.commit()

        return {
            "identity_id": identity_id,
            "fingerprint": fingerprint,
            "status": "PENDING"
        }

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()
