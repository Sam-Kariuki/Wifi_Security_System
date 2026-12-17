"""Forensic evidence verification and external anchor manifests."""

import hashlib
import json
from datetime import datetime, timezone


def canonical_json(value):
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False
    )


def verify_database_records(connection):
    """
    Compare DEVICE_OBSERVATION evidence payloads with their
    corresponding device_observations database rows.

    This is deliberately separate from hash-chain verification.
    """
    cursor = connection.cursor()
    cursor.execute("""
        SELECT id, source_record_id, payload_json
        FROM evidence_chain
        WHERE record_type = 'DEVICE_OBSERVATION'
        ORDER BY id
    """)
    records = cursor.fetchall()

    checked = 0
    mismatches = []

    for chain_id, source_id, payload_json in records:
        checked += 1

        cursor.execute("""
            SELECT id, ip_address, mac_address, hostname,
                   observed_at, scan_run_id, hostname_source
            FROM device_observations
            WHERE id = ?
        """, (source_id,))
        source = cursor.fetchone()

        if source is None:
            mismatches.append({
                "chain_id": chain_id,
                "source_record_id": source_id,
                "reason": "Source database record is missing"
            })
            continue

        try:
            payload = json.loads(payload_json)
        except (TypeError, ValueError):
            mismatches.append({
                "chain_id": chain_id,
                "source_record_id": source_id,
                "reason": "Evidence payload is not valid JSON"
            })
            continue

        actual = {
            "ip_address": source[1],
            "mac_address": source[2],
            "hostname": source[3],
            "observed_at": source[4],
        }

        if "scan_run_id" in payload:
            actual["scan_run_id"] = source[5]

        # Older evidence records do not contain this field.
        if "hostname_source" in payload:
            actual["hostname_source"] = source[6]

        if canonical_json(payload) != canonical_json(actual):
            mismatches.append({
                "chain_id": chain_id,
                "source_record_id": source_id,
                "reason": "Evidence payload differs from database record"
            })

    return {
        "valid": not mismatches,
        "checked": checked,
        "mismatches": mismatches,
        "scope": "DEVICE_OBSERVATION records only"
    }


def create_anchor_manifest(connection):
    """Create a portable manifest for retention outside the database."""
    cursor = connection.cursor()
    cursor.execute("""
        SELECT id, record_hash
        FROM evidence_chain
        ORDER BY id DESC
        LIMIT 1
    """)
    latest = cursor.fetchone()

    cursor.execute("SELECT COUNT(*) FROM evidence_chain")
    count = cursor.fetchone()[0]

    manifest = {
        "format": "wifi-security-evidence-anchor",
        "version": 1,
        "created_at_utc": datetime.now(timezone.utc).isoformat(
            timespec="seconds"
        ),
        "chain_record_count": count,
        "latest_chain_id": latest[0] if latest else None,
        "latest_record_hash": latest[1] if latest else None,
        "purpose": (
            "External reference snapshot. Retain this file separately "
            "from the application database."
        )
    }

    manifest["manifest_sha256"] = hashlib.sha256(
        canonical_json(manifest).encode("utf-8")
    ).hexdigest()

    return manifest


def verify_anchor_manifest(connection, manifest):
    """Compare a retained manifest with the current chain state."""
    if not isinstance(manifest, dict):
        return {"valid": False, "error": "Manifest must be a JSON object."}

    if manifest.get("format") != "wifi-security-evidence-anchor":
        return {"valid": False, "error": "Unrecognized manifest format."}

    if manifest.get("version") != 1:
        return {"valid": False, "error": "Unsupported manifest version."}

    supplied_digest = manifest.get("manifest_sha256")
    unsigned = dict(manifest)
    unsigned.pop("manifest_sha256", None)

    expected_digest = hashlib.sha256(
        canonical_json(unsigned).encode("utf-8")
    ).hexdigest()

    if not isinstance(supplied_digest, str) or supplied_digest != expected_digest:
        return {
            "valid": False,
            "error": "Manifest integrity check failed."
        }

    current = create_anchor_manifest(connection)

    matches = (
        manifest.get("chain_record_count") == current["chain_record_count"]
        and manifest.get("latest_chain_id") == current["latest_chain_id"]
        and manifest.get("latest_record_hash") == current["latest_record_hash"]
    )

    return {
        "valid": matches,
        "error": None if matches else (
            "The current chain does not match the retained anchor."
        ),
        "anchored_record_count": manifest.get("chain_record_count"),
        "current_record_count": current["chain_record_count"],
        "anchored_latest_hash": manifest.get("latest_record_hash"),
        "current_latest_hash": current.get("latest_record_hash")
    }
