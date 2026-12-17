import datetime
import ssl
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from security.server_config import build_server_config


@pytest.fixture
def tls_files(tmp_path):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, "localhost")
    ])
    now = datetime.datetime.now(datetime.timezone.utc)

    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=1))
        .not_valid_after(now + datetime.timedelta(days=2))
        .add_extension(
            x509.SubjectAlternativeName([
                x509.DNSName("localhost"),
                x509.IPAddress(__import__("ipaddress").ip_address("127.0.0.1")),
            ]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )

    cert_path = tmp_path / "server.crt"
    key_path = tmp_path / "server.key"

    cert_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


def test_safe_local_defaults_and_generated_certificate_fallback(tls_files):
    cert, key = tls_files

    result = build_server_config(
        {"server_certificate": cert, "server_key": key},
        environ={},
    )

    assert result["host"] == "127.0.0.1"
    assert result["port"] == 5000
    assert result["ssl_context"] == (str(cert), str(key))


def test_custom_host_port_and_tls_paths(tls_files):
    cert, key = tls_files

    result = build_server_config(
        {"server_certificate": cert, "server_key": key},
        environ={
            "WIFI_SECURITY_BIND_HOST": "0.0.0.0",
            "WIFI_SECURITY_PORT": "5443",
            "WIFI_SECURITY_TLS_CERT_FILE": str(cert),
            "WIFI_SECURITY_TLS_KEY_FILE": str(key),
        },
    )

    assert result["host"] == "0.0.0.0"
    assert result["port"] == 5443
    assert result["ssl_context"] == (str(cert), str(key))


def test_custom_certificate_and_key_must_be_supplied_together(tls_files):
    cert, _ = tls_files

    with pytest.raises(ValueError, match="must be configured together"):
        build_server_config(
            {"server_certificate": cert, "server_key": cert},
            environ={"WIFI_SECURITY_TLS_CERT_FILE": str(cert)},
        )


@pytest.mark.parametrize("port", ["zero", "0", "65536", "-1"])
def test_invalid_port_is_rejected(tls_files, port):
    cert, key = tls_files

    with pytest.raises(ValueError):
        build_server_config(
            {"server_certificate": cert, "server_key": key},
            environ={"WIFI_SECURITY_PORT": port},
        )


def test_missing_certificate_is_rejected(tmp_path):
    cert = tmp_path / "missing.crt"
    key = tmp_path / "missing.key"

    with pytest.raises(FileNotFoundError):
        build_server_config(
            {"server_certificate": cert, "server_key": key},
            environ={},
        )


def test_mismatched_certificate_and_key_are_rejected(tls_files, tmp_path):
    cert, key = tls_files
    another_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    other_key_path = tmp_path / "other.key"
    other_key_path.write_bytes(
        another_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )

    with pytest.raises(ValueError, match="could not be loaded together"):
        build_server_config(
            {"server_certificate": cert, "server_key": other_key_path},
            environ={},
        )
