import sqlite3

import pytest

import database.database as database_module


ADMIN_ID = 1
ADMIN_USERNAME = "TestAdmin"
MAC = "02-00-00-00-00-F1"


@pytest.fixture
def isolated_database(tmp_path, monkeypatch):
    """Use a separate temporary database for every test."""
    database_path = tmp_path / "device_management_test.db"

    monkeypatch.setattr(
        database_module,
        "DATABASE_FILE",
        database_path,
    )

    database_module.initialize_application_database()

    return database_path


def insert_test_device(database_path, mac_address=MAC):
    connection = sqlite3.connect(database_path)

    try:
        connection.execute(
            """
            INSERT INTO devices (
                ip_address,
                mac_address,
                hostname,
                status,
                first_seen,
                last_seen
            )
            VALUES (?, ?, ?, ?, datetime('now'), datetime('now'))
            """,
            (
                "192.0.2.10",
                mac_address,
                "Management Test",
                "Unknown",
            ),
        )
        connection.commit()
    finally:
        connection.close()


def fetch_one(database_path, query, parameters=()):
    connection = sqlite3.connect(database_path)

    try:
        return connection.execute(query, parameters).fetchone()
    finally:
        connection.close()


def test_device_management_lifecycle_and_audit(isolated_database):
    insert_test_device(isolated_database)

    # Authorize the discovered device.
    assert database_module.authorize_device(
        MAC, "Management Test", ADMIN_ID, ADMIN_USERNAME
    ) is True

    authorization = fetch_one(
        isolated_database,
        """
        SELECT status, owner_type
        FROM authorized_devices
        WHERE mac_address = ?
        """,
        (MAC,),
    )
    assert authorization == ("Authorized", "School")

    # Deactivate authorization without deleting its record.
    assert database_module.deactivate_device_authorization(
        MAC, ADMIN_ID, ADMIN_USERNAME
    ) is True

    assert fetch_one(
        isolated_database,
        "SELECT status FROM authorized_devices WHERE mac_address = ?",
        (MAC,),
    )[0] == "Deactivated"

    assert fetch_one(
        isolated_database,
        "SELECT status FROM devices WHERE mac_address = ?",
        (MAC,),
    )[0] == "Potentially Unauthorized"

    # Reactivate the existing authorization.
    assert database_module.authorize_device(
        MAC, "Management Test", ADMIN_ID, ADMIN_USERNAME
    ) is True

    assert fetch_one(
        isolated_database,
        "SELECT status FROM authorized_devices WHERE mac_address = ?",
        (MAC,),
    )[0] == "Authorized"

    # Archive the device while preserving its records.
    assert database_module.archive_device(
        MAC, ADMIN_ID, ADMIN_USERNAME
    ) is True

    assert fetch_one(
        isolated_database,
        "SELECT is_archived FROM devices WHERE mac_address = ?",
        (MAC,),
    )[0] == 1

    # An archived device must not be authorized.
    with pytest.raises(ValueError, match="Archived devices"):
        database_module.authorize_device(
            MAC, "Management Test", ADMIN_ID, ADMIN_USERNAME
        )

    # Restore the device with an administrator justification.
    assert database_module.restore_device(
        MAC,
        ADMIN_ID,
        ADMIN_USERNAME,
        "Reviewed and approved for restoration.",
    ) is True

    assert fetch_one(
        isolated_database,
        "SELECT is_archived FROM devices WHERE mac_address = ?",
        (MAC,),
    )[0] == 0

    # Verify the complete management audit sequence.
    actions = fetch_one(
        isolated_database,
        """
        SELECT GROUP_CONCAT(action, ',')
        FROM (
            SELECT action
            FROM device_management_audit
            ORDER BY id
        )
        """,
    )[0]

    assert actions.split(",") == [
        "DEVICE_AUTHORIZED",
        "AUTHORIZATION_DEACTIVATED",
        "DEVICE_AUTHORIZED",
        "DEVICE_ARCHIVED",
        "DEVICE_RESTORED",
    ]

    restoration_details = fetch_one(
        isolated_database,
        """
        SELECT details
        FROM device_management_audit
        WHERE action = 'DEVICE_RESTORED'
        """,
    )[0]

    assert "Reviewed and approved for restoration." in restoration_details


def test_management_operations_return_false_for_unknown_device(
    isolated_database,
):
    assert database_module.authorize_device(
        MAC, "Unknown Device", ADMIN_ID, ADMIN_USERNAME
    ) is False

    assert database_module.deactivate_device_authorization(
        MAC, ADMIN_ID, ADMIN_USERNAME
    ) is False

    assert database_module.archive_device(
        MAC, ADMIN_ID, ADMIN_USERNAME
    ) is False

    assert database_module.restore_device(
        MAC, ADMIN_ID, ADMIN_USERNAME
    ) is False


def test_authorization_rejects_empty_device_name(isolated_database):
    insert_test_device(isolated_database)

    with pytest.raises(ValueError, match="Device name is required"):
        database_module.authorize_device(
            MAC, "   ", ADMIN_ID, ADMIN_USERNAME
        )


def test_restore_rejects_oversized_justification(isolated_database):
    insert_test_device(isolated_database)

    assert database_module.archive_device(
        MAC, ADMIN_ID, ADMIN_USERNAME
    ) is True

    with pytest.raises(ValueError, match="2000 characters"):
        database_module.restore_device(
            MAC,
            ADMIN_ID,
            ADMIN_USERNAME,
            "x" * 2001,
        )

    # Rejected restoration must leave the device archived.
    assert fetch_one(
        isolated_database,
        "SELECT is_archived FROM devices WHERE mac_address = ?",
        (MAC,),
    )[0] == 1
