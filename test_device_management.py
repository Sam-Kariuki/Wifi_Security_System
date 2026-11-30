from database.database import (
    get_connection,
    authorize_device,
    deactivate_device_authorization,
    archive_device,
    restore_device
)

MAC = "02-00-00-00-00-F1"
ADMIN_ID = 1
ADMIN = "Admin"

# Create a synthetic test device
connection = get_connection()
cursor = connection.cursor()

cursor.execute("""
    INSERT INTO devices (
        ip_address, mac_address, hostname,
        status, first_seen, last_seen
    )
    VALUES (?, ?, ?, ?, datetime('now'), datetime('now'))
""", ("192.0.2.10", MAC, "Management Test", "Unknown"))

connection.commit()
connection.close()

try:
    print("1. Authorize:",
          authorize_device(MAC, "Management Test", ADMIN_ID, ADMIN))

    print("2. Deactivate:",
          deactivate_device_authorization(MAC, ADMIN_ID, ADMIN))

    print("3. Reauthorize:",
          authorize_device(MAC, "Management Test", ADMIN_ID, ADMIN))

    print("4. Archive:",
          archive_device(MAC, ADMIN_ID, ADMIN))

    try:
        authorize_device(MAC, "Management Test", ADMIN_ID, ADMIN)
        print("5. ERROR: Archived device was authorized.")
    except ValueError as error:
        print("5. Archived authorization blocked:", error)

    print("6. Restore:",
          restore_device(MAC, ADMIN_ID, ADMIN))

    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        SELECT action
        FROM device_management_audit
        WHERE mac_address = ?
        ORDER BY id
    """, (MAC,))

    print("\nAudit history:")
    for row in cursor.fetchall():
        print(row[0])

    connection.close()

finally:
    # Clean up only the synthetic test records
    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute(
        "DELETE FROM device_management_audit WHERE mac_address = ?",
        (MAC,)
    )
    cursor.execute(
        "DELETE FROM authorized_devices WHERE mac_address = ?",
        (MAC,)
    )
    cursor.execute(
        "DELETE FROM devices WHERE mac_address = ?",
        (MAC,)
    )

    connection.commit()
    connection.close()

    print("\nSynthetic test records cleaned up.")
