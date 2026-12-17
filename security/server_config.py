"""Validated runtime configuration for the Wi-Fi Security System server."""

import os
import ssl
from pathlib import Path


def build_server_config(server_files, environ=None):
    """Build a validated HTTPS server configuration.

    Custom TLS certificate and key paths must be supplied together.
    Automatically generated certificates remain the fallback.
    """
    env = os.environ if environ is None else environ

    host = env.get("WIFI_SECURITY_BIND_HOST", "127.0.0.1").strip()
    if not host:
        raise ValueError("WIFI_SECURITY_BIND_HOST cannot be empty.")

    try:
        port = int(env.get("WIFI_SECURITY_PORT", "5000"))
    except (TypeError, ValueError) as exc:
        raise ValueError("WIFI_SECURITY_PORT must be a valid integer.") from exc

    if not 1 <= port <= 65535:
        raise ValueError("WIFI_SECURITY_PORT must be between 1 and 65535.")

    custom_cert = env.get("WIFI_SECURITY_TLS_CERT_FILE", "").strip()
    custom_key = env.get("WIFI_SECURITY_TLS_KEY_FILE", "").strip()

    if bool(custom_cert) != bool(custom_key):
        raise ValueError(
            "WIFI_SECURITY_TLS_CERT_FILE and "
            "WIFI_SECURITY_TLS_KEY_FILE must be configured together."
        )

    if custom_cert:
        cert_path = Path(custom_cert).expanduser()
        key_path = Path(custom_key).expanduser()
    else:
        cert_path = Path(server_files["server_certificate"])
        key_path = Path(server_files["server_key"])

    for description, path in (
        ("TLS certificate", cert_path),
        ("TLS private key", key_path),
    ):
        if not path.is_file():
            raise FileNotFoundError(
                f"{description} file does not exist or is not a regular file: {path}"
            )

    # Validate that the certificate and private key can be loaded together.
    try:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(
            certfile=str(cert_path),
            keyfile=str(key_path),
        )
    except (OSError, ssl.SSLError) as exc:
        raise ValueError(
            "The configured TLS certificate and private key could not be loaded "
            "together. Check their format, permissions and matching key pair."
        ) from exc

    return {
        "host": host,
        "port": port,
        "ssl_context": (str(cert_path), str(key_path)),
    }
