"""Cross-platform command-line interface for endpoint management."""

import argparse
import getpass
import json
import os
import platform
import re
import subprocess
import sys
import stat
from pathlib import Path

from endpoint_agent.provision import provision

if sys.platform == "win32":
    from endpoint_agent.windows_key_manager import DEFAULT_STORAGE
else:
    from endpoint_agent.key_manager import DEFAULT_STORAGE

from endpoint_agent.client import (
    _validate_server_url,
    authenticate_device,
    enroll_device,
    enroll_device_with_code,
)


CONFIG_FILE = DEFAULT_STORAGE / "endpoint_config.json"


def protect_config_file(path):
    """Apply restrictive permissions to a configuration file."""
    if os.name == "nt":
        from endpoint_agent.windows_key_manager import _current_user_sid

        sid = _current_user_sid()
        subprocess.run(
            [
                "icacls",
                str(path),
                "/inheritance:r",
                "/grant:r",
                f"*{sid}:F",
                "*S-1-5-18:F",
            ],
            check=True,
            capture_output=True,
            text=True,
        )
    else:
        os.chmod(path, 0o600)


def save_config(config):
    """Save endpoint configuration without overwriting existing data."""
    DEFAULT_STORAGE.mkdir(parents=True, exist_ok=True)

    if os.name != "nt":
        os.chmod(DEFAULT_STORAGE, 0o700)

    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW

    descriptor = os.open(CONFIG_FILE, flags, 0o600)

    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            json.dump(config, stream, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())

        protect_config_file(CONFIG_FILE)

    except Exception:
        # Do not remove a file after it has been completely written.
        # A permission-hardening failure must be reported for manual
        # remediation rather than risking deletion of valid configuration.
        raise


def load_config():
    """Load saved endpoint configuration."""
    if not CONFIG_FILE.is_file():
        raise FileNotFoundError(
            "Endpoint configuration is missing. Enroll this endpoint first."
        )

    if os.name != "nt":
        mode = CONFIG_FILE.stat().st_mode & 0o777
        if mode & 0o077:
            raise PermissionError(
                "Endpoint configuration permissions are too broad."
            )

    with CONFIG_FILE.open("r", encoding="utf-8") as stream:
        config = json.load(stream)

    if not isinstance(config, dict):
        raise ValueError("Endpoint configuration is invalid.")

    required = {"server_url", "identity_id", "device_name"}
    if not required.issubset(config):
        raise ValueError("Endpoint configuration is incomplete.")

    config["server_url"] = _validate_server_url(config["server_url"])

    if config.get("ca_file"):
        ca_path = Path(config["ca_file"])
        if ca_path.is_symlink() or not ca_path.is_file():
            raise ValueError("Saved CA certificate path is invalid.")

    if (
        not isinstance(config["identity_id"], str)
        or not config["identity_id"]
        or len(config["identity_id"]) > 64
    ):
        raise ValueError("Saved endpoint identity is invalid.")

    if (
        not isinstance(config["device_name"], str)
        or not 1 <= len(config["device_name"]) <= 100
    ):
        raise ValueError("Saved endpoint name is invalid.")

    return config


def collect_connection():
    server_url = input("HTTPS server URL: ").strip()
    ca_file = input(
        "CA certificate path (press Enter to use system trust): "
    ).strip() or None

    server_url = _validate_server_url(server_url)

    if ca_file:
        supplied_path = Path(ca_file).expanduser()
        if supplied_path.is_symlink() or not supplied_path.is_file():
            raise FileNotFoundError(
                "CA certificate must be an existing regular file, not a symbolic link."
            )
        ca_file = str(supplied_path.resolve())

    return server_url, ca_file


def command_provision(_args):
    return provision()


def command_enroll(_args):
    if not (DEFAULT_STORAGE / "device_public_key.pub").is_file():
        raise FileNotFoundError(
            "No endpoint keypair found. Run provision first."
        )

    if CONFIG_FILE.exists():
        raise FileExistsError(
            "This endpoint already has a saved enrollment configuration."
        )

    server_url, ca_file = collect_connection()

    device_name = input(
        f"Endpoint name [{platform.node()}]: "
    ).strip() or platform.node()

    print("\nChoose enrollment method:")
    print("1. Administrator invitation token")
    print("2. Eight-digit numeric enrollment code")

    method = input("Selection (1/2): ").strip()

    if method == "1":
        secret = getpass.getpass("Invitation token: ")
        result = enroll_device(
            server_url,
            secret,
            device_name,
            ca_file=ca_file,
        )
    elif method == "2":
        secret = getpass.getpass("Eight-digit enrollment code: ")
        result = enroll_device_with_code(
            server_url,
            secret,
            device_name,
            ca_file=ca_file,
        )
    else:
        print("Invalid selection.")
        return 1

    secret = None

    save_config({
        "server_url": server_url,
        "ca_file": ca_file,
        "identity_id": result["identity_id"],
        "device_name": device_name,
    })

    print("\nEnrollment submitted successfully.")
    print("Identity ID:", result["identity_id"])
    print("Status:", result["status"])
    print("Administrator approval is required before authentication.")
    return 0


def command_recover_config(_args):
    """Reconstruct local configuration after successful server enrollment."""
    private_key = DEFAULT_STORAGE / "device_private_key.pem"
    public_key = DEFAULT_STORAGE / "device_public_key.pub"

    for key_path in (private_key, public_key):
        try:
            info = key_path.lstat()
        except FileNotFoundError:
            raise FileNotFoundError(
                "The existing endpoint keypair is required for recovery."
            )

        reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
        if (
            stat.S_ISLNK(info.st_mode)
            or not stat.S_ISREG(info.st_mode)
            or getattr(info, "st_file_attributes", 0) & reparse_flag
        ):
            raise ValueError(
                f"Endpoint key path is not a regular protected file: {key_path}"
            )

    if CONFIG_FILE.exists():
        raise FileExistsError(
            "An endpoint configuration already exists. "
            "It will not be overwritten."
        )

    server_url, ca_file = collect_connection()

    identity_id = input(
        "Identity ID returned by the original enrollment: "
    ).strip().upper()

    if not re.fullmatch(r"DEV-[0-9A-F]{12}", identity_id):
        raise ValueError("Invalid endpoint identity ID format.")

    device_name = input(
        f"Endpoint name [{platform.node()}]: "
    ).strip() or platform.node()

    if not 1 <= len(device_name) <= 100:
        raise ValueError("Endpoint name must contain 1–100 characters.")

    save_config({
        "server_url": server_url,
        "ca_file": ca_file,
        "identity_id": identity_id,
        "device_name": device_name,
    })

    print("\\nLocal endpoint configuration recovered.")
    print("Identity ID:", identity_id)
    print("No new enrollment request was submitted.")
    print("Authentication will still require administrator approval.")
    return 0


def command_authenticate(_args):
    config = load_config()

    passphrase = getpass.getpass("Endpoint key passphrase: ")

    try:
        result = authenticate_device(
            server_url=config["server_url"],
            identity_id=config["identity_id"],
            passphrase=passphrase,
            metadata={
                "hostname": platform.node(),
                "os_name": platform.system(),
                "os_version": platform.release(),
            },
            ca_file=config.get("ca_file"),
        )
    finally:
        passphrase = None

    print("\nEndpoint authentication successful.")
    print("Identity ID:", result["identity_id"])
    print("Verified at:", result.get("verified_at") or "Not supplied")
    return 0


def main():
    parser = argparse.ArgumentParser(
        description="Wi-Fi Security System endpoint management"
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    provision_parser = subparsers.add_parser(
        "provision",
        help="Generate a local encrypted Ed25519 keypair"
    )
    provision_parser.set_defaults(handler=command_provision)

    enroll_parser = subparsers.add_parser(
        "enroll",
        help="Enroll using an invitation token or numeric code"
    )
    enroll_parser.set_defaults(handler=command_enroll)

    recovery_parser = subparsers.add_parser(
        "recover-config",
        help="Recover local configuration after successful enrollment"
    )
    recovery_parser.set_defaults(handler=command_recover_config)

    auth_parser = subparsers.add_parser(
        "authenticate",
        help="Authenticate an approved endpoint"
    )
    auth_parser.set_defaults(handler=command_authenticate)

    args = parser.parse_args()

    try:
        return args.handler(args)
    except (ValueError, OSError, KeyError, TypeError) as error:
        print(f"\nEndpoint operation failed: {error}", file=sys.stderr)
        return 1
    except Exception as error:
        from endpoint_agent.client import EndpointClientError

        if isinstance(error, EndpointClientError):
            print(f"\nEndpoint operation failed: {error}", file=sys.stderr)
            return 1
        raise


if __name__ == "__main__":
    sys.exit(main())
