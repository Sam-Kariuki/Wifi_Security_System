"""Append-only SHA-256 hash chain for forensic audit records."""

import hashlib
import json


def ensure_chain_table(cursor):
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS evidence_chain (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            record_type TEXT NOT NULL,
            source_record_id INTEGER NOT NULL,
            payload_json TEXT NOT NULL,
            timestamp TEXT NOT NULL,
            previous_hash TEXT,
            record_hash TEXT NOT NULL UNIQUE,
            UNIQUE(record_type, source_record_id)
        )
    """)


def _canonical_record(record_type, source_record_id, payload_json,
                      timestamp, previous_hash):
    return json.dumps({
        "record_type": record_type,
        "source_record_id": source_record_id,
        "payload": json.loads(payload_json),
        "timestamp": timestamp,
        "previous_hash": previous_hash,
    }, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def append_chain_record(cursor, record_type, source_record_id,
                        payload, timestamp):
    """Append one audit record using the caller's active transaction."""
    ensure_chain_table(cursor)

    cursor.execute("""
        SELECT record_hash
        FROM evidence_chain
        ORDER BY id DESC
        LIMIT 1
    """)
    row = cursor.fetchone()
    previous_hash = row[0] if row else None

    payload_json = json.dumps(
        payload or {},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )

    canonical = _canonical_record(
        record_type,
        int(source_record_id),
        payload_json,
        timestamp,
        previous_hash,
    )
    record_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    cursor.execute("""
        INSERT INTO evidence_chain (
            record_type, source_record_id, payload_json,
            timestamp, previous_hash, record_hash
        ) VALUES (?, ?, ?, ?, ?, ?)
    """, (
        record_type,
        int(source_record_id),
        payload_json,
        timestamp,
        previous_hash,
        record_hash,
    ))

    return record_hash


def verify_chain(connection):
    """Verify ordering, previous-hash links and record hashes."""
    cursor = connection.cursor()

    try:
        cursor.execute("""
            SELECT name FROM sqlite_master
            WHERE type = 'table' AND name = 'evidence_chain'
        """)
        if cursor.fetchone() is None:
            return {
                "valid": True,
                "checked": 0,
                "error": "No hash-chain records exist yet.",
            }

        cursor.execute("""
            SELECT id, record_type, source_record_id, payload_json,
                   timestamp, previous_hash, record_hash
            FROM evidence_chain
            ORDER BY id
        """)

        rows = cursor.fetchall()
        expected_previous = None

        for row in rows:
            (row_id, record_type, source_record_id, payload_json,
             timestamp, previous_hash, stored_hash) = row

            if previous_hash != expected_previous:
                return {
                    "valid": False,
                    "checked": row_id,
                    "error": f"Previous-hash mismatch at chain row {row_id}.",
                }

            try:
                canonical = _canonical_record(
                    record_type,
                    source_record_id,
                    payload_json,
                    timestamp,
                    previous_hash,
                )
            except (TypeError, ValueError, json.JSONDecodeError):
                return {
                    "valid": False,
                    "checked": row_id,
                    "error": f"Invalid payload at chain row {row_id}.",
                }

            calculated = hashlib.sha256(
                canonical.encode("utf-8")
            ).hexdigest()

            if calculated != stored_hash:
                return {
                    "valid": False,
                    "checked": row_id,
                    "error": f"Record hash mismatch at chain row {row_id}.",
                }

            expected_previous = stored_hash

        return {
            "valid": True,
            "checked": len(rows),
            "error": None,
        }

    finally:
        cursor.close()
