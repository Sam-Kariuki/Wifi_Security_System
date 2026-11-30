
import re
import sqlite3
from datetime import datetime, timezone
from getpass import getpass

from werkzeug.security import generate_password_hash

from database.database import get_connection


def create_admin():

    print("\nWI-FI SECURITY SYSTEM")
    print("INITIAL ADMINISTRATOR SETUP")
    print("=" * 45)

    # Check whether an administrator already exists
    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        SELECT COUNT(*)
        FROM administrators
    """)

    admin_count = cursor.fetchone()[0]

    if admin_count > 0:
        connection.close()
        print("\nAn administrator account already exists.")
        print("Initial setup is disabled.")
        return

    # Get username
    username = input("\nAdministrator username: ").strip()

    if not re.fullmatch(r"[A-Za-z0-9_.-]{3,32}", username):
        connection.close()
        print("Invalid username.")
        print("Use 3-32 letters, numbers, dots, underscores or hyphens.")
        return

    # Get password privately
    password = getpass("Create administrator password: ")
    confirmation = getpass("Confirm administrator password: ")

    if password != confirmation:
        connection.close()
        print("\nPasswords do not match.")
        return

    if len(password) < 12:
        connection.close()
        print("\nPassword must contain at least 12 characters.")
        return

    if len(password) > 128:
        connection.close()
        print("\nPassword is too long.")
        return

    # Generate secure password hash
    password_hash = generate_password_hash(password)

    # Record creation time in UTC
    created_at = datetime.now(timezone.utc).isoformat(
        timespec="seconds"
    )

    try:

        cursor.execute("""
            INSERT INTO administrators (
                username,
                password_hash,
                created_at,
                is_active
            )
            VALUES (?, ?, ?, 1)
        """, (
            username,
            password_hash,
            created_at
        ))

        connection.commit()

        print("\nAdministrator account created successfully.")
        print(f"Username: {username}")
        print("Password: securely hashed and stored.")

    except sqlite3.IntegrityError:
        connection.rollback()
        print("\nCould not create administrator.")
        print("The username may already exist.")

    finally:
        connection.close()


if __name__ == "__main__":
    create_admin()
