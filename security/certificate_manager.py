"""Persistent local CA and HTTPS server certificate provisioning."""

import ipaddress
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from security.platform_security import secure_directory, secure_private_file


BASE_DIR = Path(__file__).resolve().parent.parent
CERT_DIR = Path(
    os.environ.get("WIFI_SECURITY_CERT_DIR", BASE_DIR / "certificates")
).expanduser().resolve()

CA_KEY = CERT_DIR / "ca.key"
CA_CERT = CERT_DIR / "ca.crt"
SERVER_KEY = CERT_DIR / "server.key"
SERVER_CERT = CERT_DIR / "server.crt"


def _write_new(path, data, private=False):
    with path.open("xb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())

    if private:
        secure_private_file(path)


def _load_key(path):
    return serialization.load_pem_private_key(
        path.read_bytes(), password=None
    )


def _configured_names():
    names = {
        "localhost",
        *filter(None, os.environ.get(
            "WIFI_SECURITY_HOSTNAMES", ""
        ).split(",")),
    }

    addresses = {
        "127.0.0.1",
        "::1",
        *filter(None, os.environ.get(
            "WIFI_SECURITY_IPS", ""
        ).split(",")),
    }

    san = []

    for name in sorted(names):
        name = name.strip()
        if not name:
            continue
        try:
            san.append(x509.IPAddress(ipaddress.ip_address(name)))
        except ValueError:
            san.append(x509.DNSName(name))

    for address in sorted(addresses):
        san.append(x509.IPAddress(ipaddress.ip_address(address.strip())))

    return san


def _verify_rsa_signature(certificate, issuer_public_key):
    """Verify an RSA certificate signature using its issuer public key."""
    if not isinstance(issuer_public_key, rsa.RSAPublicKey):
        raise ValueError("Unsupported certificate issuer key type.")

    try:
        issuer_public_key.verify(
            certificate.signature,
            certificate.tbs_certificate_bytes,
            padding.PKCS1v15(),
            certificate.signature_hash_algorithm,
        )
    except Exception as exc:
        raise ValueError(
            "Certificate signature verification failed."
        ) from exc


def _validate_existing():
    ca_key = _load_key(CA_KEY)
    server_key = _load_key(SERVER_KEY)

    ca_cert = x509.load_pem_x509_certificate(CA_CERT.read_bytes())
    server_cert = x509.load_pem_x509_certificate(
        SERVER_CERT.read_bytes()
    )

    if not isinstance(ca_key, rsa.RSAPrivateKey):
        raise ValueError("Existing CA private key is not RSA.")

    if not isinstance(server_key, rsa.RSAPrivateKey):
        raise ValueError("Existing server private key is not RSA.")

    if ca_key.key_size < 3072 or server_key.key_size < 2048:
        raise ValueError("Existing certificate key size is insufficient.")

    if ca_key.public_key().public_numbers() != (
        ca_cert.public_key().public_numbers()
    ):
        raise ValueError("Existing CA certificate and key do not match.")

    if server_key.public_key().public_numbers() != (
        server_cert.public_key().public_numbers()
    ):
        raise ValueError("Existing server certificate and key do not match.")

    if ca_cert.issuer != ca_cert.subject:
        raise ValueError("Existing CA certificate is not self-issued.")

    if server_cert.issuer != ca_cert.subject:
        raise ValueError("Existing server certificate has an unexpected issuer.")

    now = datetime.now(timezone.utc)

    for label, certificate in (
        ("CA", ca_cert),
        ("Server", server_cert),
    ):
        not_before = certificate.not_valid_before_utc
        not_after = certificate.not_valid_after_utc

        if not_before > now or not_after <= now:
            raise ValueError(
                f"Existing {label} certificate is outside its validity period."
            )

    ca_constraints = ca_cert.extensions.get_extension_for_class(
        x509.BasicConstraints
    ).value

    if not ca_constraints.ca or ca_constraints.path_length != 0:
        raise ValueError("Existing CA constraints are invalid.")

    ca_usage = ca_cert.extensions.get_extension_for_class(
        x509.KeyUsage
    ).value

    if not ca_usage.key_cert_sign or not ca_usage.crl_sign:
        raise ValueError("Existing CA key usage is invalid.")

    server_constraints = server_cert.extensions.get_extension_for_class(
        x509.BasicConstraints
    ).value

    if server_constraints.ca:
        raise ValueError("Server certificate must not be a CA.")

    server_usage = server_cert.extensions.get_extension_for_class(
        x509.KeyUsage
    ).value

    if not server_usage.digital_signature or not server_usage.key_encipherment:
        raise ValueError("Existing server certificate key usage is invalid.")

    server_extended_usage = server_cert.extensions.get_extension_for_class(
        x509.ExtendedKeyUsage
    ).value

    if ExtendedKeyUsageOID.SERVER_AUTH not in server_extended_usage:
        raise ValueError("Existing certificate is not valid for server TLS.")

    _verify_rsa_signature(ca_cert, ca_cert.public_key())
    _verify_rsa_signature(server_cert, ca_cert.public_key())

    ca_ski = ca_cert.extensions.get_extension_for_class(
        x509.SubjectKeyIdentifier
    ).value
    ca_aki = ca_cert.extensions.get_extension_for_class(
        x509.AuthorityKeyIdentifier
    ).value
    server_ski = server_cert.extensions.get_extension_for_class(
        x509.SubjectKeyIdentifier
    ).value
    server_aki = server_cert.extensions.get_extension_for_class(
        x509.AuthorityKeyIdentifier
    ).value

    expected_ca_ski = x509.SubjectKeyIdentifier.from_public_key(
        ca_cert.public_key()
    ).digest
    expected_server_ski = x509.SubjectKeyIdentifier.from_public_key(
        server_cert.public_key()
    ).digest

    if ca_ski.digest != expected_ca_ski:
        raise ValueError("CA Subject Key Identifier does not match its public key.")
    if ca_aki.key_identifier != ca_ski.digest:
        raise ValueError("CA Authority Key Identifier does not match its issuer.")
    if server_ski.digest != expected_server_ski:
        raise ValueError("Server Subject Key Identifier does not match its public key.")
    if server_aki.key_identifier != ca_ski.digest:
        raise ValueError("Server Authority Key Identifier does not match the CA.")

    existing_san = server_cert.extensions.get_extension_for_class(
        x509.SubjectAlternativeName
    ).value

    for requested in _configured_names():
        if requested not in existing_san:
            raise ValueError(
                "Existing server certificate does not cover configured "
                f"hostname/IP: {requested.value}"
            )

    return {
        "ca_certificate": CA_CERT,
        "server_certificate": SERVER_CERT,
        "server_key": SERVER_KEY,
    }


def ensure_certificates():
    secure_directory(CERT_DIR)

    paths = (CA_KEY, CA_CERT, SERVER_KEY, SERVER_CERT)
    present = [path.exists() for path in paths]

    if any(present):
        if not all(present):
            raise FileExistsError(
                "Incomplete certificate installation detected. "
                "No existing certificate or key was overwritten."
            )

        for path in paths:
            if path.is_symlink():
                raise ValueError("Certificate files cannot be symbolic links.")

        for path in (CA_KEY, SERVER_KEY):
            secure_private_file(path)

        return _validate_existing()

    now = datetime.now(timezone.utc)
    ca_key = rsa.generate_private_key(
        public_exponent=65537, key_size=3072
    )
    server_key = rsa.generate_private_key(
        public_exponent=65537, key_size=2048
    )

    ca_name = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, "Wi-Fi Security Local CA"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Wi-Fi Security System"),
    ])

    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=3650))
        .add_extension(
            x509.BasicConstraints(ca=True, path_length=0),
            critical=True,
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(
                ca_key.public_key()
            ),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )

    server_name = x509.Name([
        x509.NameAttribute(
            NameOID.COMMON_NAME, "Wi-Fi Security System Server"
        )
    ])

    server_cert = (
        x509.CertificateBuilder()
        .subject_name(server_name)
        .issuer_name(ca_cert.subject)
        .public_key(server_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=825))
        .add_extension(
            x509.SubjectAlternativeName(_configured_names()),
            critical=False,
        )
        .add_extension(
            x509.BasicConstraints(ca=False, path_length=None),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(
                server_key.public_key()
            ),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(
                ca_key.public_key()
            ),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )

    ca_key_data = ca_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    server_key_data = server_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )

    _write_new(CA_KEY, ca_key_data, private=True)
    _write_new(CA_CERT, ca_cert.public_bytes(serialization.Encoding.PEM))
    _write_new(SERVER_KEY, server_key_data, private=True)
    _write_new(
        SERVER_CERT, server_cert.public_bytes(serialization.Encoding.PEM)
    )

    return _validate_existing()
