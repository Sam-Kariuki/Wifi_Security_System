"""
Interactive endpoint identity provisioning.

Generates a local encrypted Ed25519 keypair.
Does not communicate with or enroll into the server.
"""

import base64
import getpass
import hashlib
import sys

from pathlib import Path

if sys.platform == "win32":
    from endpoint_agent.windows_key_manager import (
        DEFAULT_STORAGE,
        generate_device_keypair,
    )
else:
    from endpoint_agent.key_manager import (
        DEFAULT_STORAGE,
        generate_device_keypair,
    )


def provision():
    print("=" * 65)
    print("WI-FI SECURITY SYSTEM - ENDPOINT PROVISIONING")
    print("=" * 65)

    storage = DEFAULT_STORAGE

    if storage.exists():
        private_file = storage / "device_private_key.pem"
        public_file = storage / "device_public_key.pub"

        if private_file.exists() or public_file.exists():
            print("\nAn endpoint keypair already exists.")
            print("Provisioning has been stopped to protect existing keys.")
            return 1

    print("\nThis process creates a local cryptographic endpoint identity.")
    print("The private key remains encrypted on this device.")
    print("No network connection or server enrollment will occur.")
    print("\nDefault key storage:")
    print(storage)

    confirmation = input(
        "\nContinue with local key generation? (yes/no): "
    ).strip().lower()

    if confirmation != "yes":
        print("Provisioning cancelled.")
        return 0

    passphrase = getpass.getpass(
        "\nEnter a new endpoint key passphrase (minimum 12 characters): "
    )

    confirmation_passphrase = getpass.getpass(
        "Confirm endpoint key passphrase: "
    )

    if passphrase != confirmation_passphrase:
        print("Passphrases do not match. Provisioning cancelled.")
        return 1

    try:
        result = generate_device_keypair(
            passphrase=passphrase,
            storage_dir=storage
        )

    except FileExistsError:
        print("\nExisting key material detected. No files were overwritten.")
        return 1

    except (ValueError, OSError, PermissionError) as error:
        print(f"\nProvisioning failed: {error}")
        return 1

    finally:
        passphrase = None
        confirmation_passphrase = None

    public_key_b64 = base64.b64encode(
        result["public_key"]
    ).decode("ascii")

    fingerprint = hashlib.sha256(
        result["public_key"]
    ).hexdigest()

    print("\n" + "=" * 65)
    print("ENDPOINT KEYPAIR CREATED SUCCESSFULLY")
    print("=" * 65)

    print("\nPublic key fingerprint:")
    print(fingerprint)

    print("\nPublic key (Base64):")
    print(public_key_b64)

    print("\nLocal storage:")
    print(result["private_key_path"])
    print(result["public_key_path"])

    print("\nPermissions:")
    print("Storage directory:", result["directory_permissions"])
    print("Private key:", result["private_key_permissions"])

    print("\nIMPORTANT:")
    print("1. The private key remains on this endpoint.")
    print("2. Submit only the public key for administrator enrollment.")
    print("3. The server must approve the pending identity.")
    print("4. Keep the passphrase confidential.")
    print("5. Protect this device against unauthorized local access.")

    print("\nProvisioning completed. Endpoint is not yet enrolled.")

    return 0


if __name__ == "__main__":
    sys.exit(provision())
