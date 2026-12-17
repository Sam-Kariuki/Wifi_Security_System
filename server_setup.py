"""Explicit server fresh-install and deployment initialization."""

import argparse
import os
from pathlib import Path

from security.certificate_manager import ensure_certificates
from security.platform_security import secure_private_file


def initialize_server(application_module=None):
    """Initialize certificates and database without replacing existing data."""
    if application_module is None:
        import app as application_module

    secret_path = Path(application_module.SECRET_KEY_FILE)
    initialize_database = application_module.initialize_application_database

    from database.database import DATABASE_FILE

    certificates = ensure_certificates()

    if secret_path.exists():
        secure_private_file(secret_path)

    database_path = Path(DATABASE_FILE)
    database_path.parent.mkdir(parents=True, exist_ok=True)

    initialize_database()

    return {
        "database": database_path,
        "secret": secret_path,
        **certificates,
    }


def main():
    parser = argparse.ArgumentParser(
        description="Initialize Wi-Fi Security System server storage."
    )
    parser.parse_args()

    try:
        result = initialize_server()
    except Exception as error:
        parser.exit(1, f"Server setup failed: {error}\n")

    print("Server initialization completed.")
    for name, path in result.items():
        print(f"{name}: {path}")


if __name__ == "__main__":
    main()
