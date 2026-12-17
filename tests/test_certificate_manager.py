"""Tests for secure local CA and HTTPS certificate provisioning."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization

import security.certificate_manager as manager


class CertificateManagerTests(unittest.TestCase):

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(
            prefix="wifi-certificate-tests-"
        )
        self.cert_dir = Path(self.temporary.name)

        self.patches = [
            patch.object(manager, "CERT_DIR", self.cert_dir),
            patch.object(manager, "CA_KEY", self.cert_dir / "ca.key"),
            patch.object(manager, "CA_CERT", self.cert_dir / "ca.crt"),
            patch.object(manager, "SERVER_KEY", self.cert_dir / "server.key"),
            patch.object(manager, "SERVER_CERT", self.cert_dir / "server.crt"),
        ]

        for item in self.patches:
            item.start()

        self.addCleanup(self._cleanup)

    def _cleanup(self):
        for item in reversed(self.patches):
            item.stop()
        self.temporary.cleanup()

    def _generate(self):
        return manager.ensure_certificates()

    def _rewrite_certificate(
        self, certificate_path, signer_key, extension_class,
        replacement=None
    ):
        """Re-sign a test certificate after changing one extension."""
        certificate = x509.load_pem_x509_certificate(
            certificate_path.read_bytes()
        )

        builder = (
            x509.CertificateBuilder()
            .subject_name(certificate.subject)
            .issuer_name(certificate.issuer)
            .public_key(certificate.public_key())
            .serial_number(certificate.serial_number)
            .not_valid_before(certificate.not_valid_before_utc)
            .not_valid_after(certificate.not_valid_after_utc)
        )

        found = False

        for extension in certificate.extensions:
            if isinstance(extension.value, extension_class):
                found = True
                if replacement is not None:
                    builder = builder.add_extension(
                        replacement, extension.critical
                    )
            else:
                builder = builder.add_extension(
                    extension.value, extension.critical
                )

        if replacement is not None and not found:
            raise AssertionError(
                f"Extension {extension_class.__name__} was not present."
            )

        modified = builder.sign(signer_key, hashes.SHA256())

        certificate_path.write_bytes(
            modified.public_bytes(serialization.Encoding.PEM)
        )

    def test_fresh_certificate_generation_succeeds(self):
        result = self._generate()

        self.assertTrue(result["ca_certificate"].is_file())
        self.assertTrue(result["server_certificate"].is_file())
        self.assertTrue(result["server_key"].is_file())

        ca = x509.load_pem_x509_certificate(
            manager.CA_CERT.read_bytes()
        )
        server = x509.load_pem_x509_certificate(
            manager.SERVER_CERT.read_bytes()
        )

        self.assertIsNotNone(
            ca.extensions.get_extension_for_class(
                x509.SubjectKeyIdentifier
            )
        )
        self.assertIsNotNone(
            ca.extensions.get_extension_for_class(
                x509.AuthorityKeyIdentifier
            )
        )
        self.assertIsNotNone(
            server.extensions.get_extension_for_class(
                x509.SubjectKeyIdentifier
            )
        )
        self.assertIsNotNone(
            server.extensions.get_extension_for_class(
                x509.AuthorityKeyIdentifier
            )
        )

    def test_existing_certificate_pair_validates(self):
        self._generate()
        result = manager._validate_existing()

        self.assertEqual(result["ca_certificate"], manager.CA_CERT)
        self.assertEqual(result["server_certificate"], manager.SERVER_CERT)

    def test_existing_certificates_are_not_overwritten(self):
        self._generate()

        paths = (
            manager.CA_KEY,
            manager.CA_CERT,
            manager.SERVER_KEY,
            manager.SERVER_CERT,
        )
        original = {path: path.read_bytes() for path in paths}

        self._generate()

        for path in paths:
            self.assertEqual(path.read_bytes(), original[path])

    def test_missing_ca_ski_is_rejected(self):
        self._generate()
        ca_key = manager._load_key(manager.CA_KEY)

        self._rewrite_certificate(
            manager.CA_CERT,
            ca_key,
            x509.SubjectKeyIdentifier,
        )

        with self.assertRaises(
            x509.ExtensionNotFound
        ):
            manager._validate_existing()

    def test_incorrect_ca_aki_is_rejected(self):
        self._generate()
        ca_key = manager._load_key(manager.CA_KEY)

        incorrect_aki = x509.AuthorityKeyIdentifier(
            key_identifier=b"\x00" * 20,
            authority_cert_issuer=None,
            authority_cert_serial_number=None,
        )

        self._rewrite_certificate(
            manager.CA_CERT,
            ca_key,
            x509.AuthorityKeyIdentifier,
            incorrect_aki,
        )

        with self.assertRaisesRegex(
            ValueError, "CA Authority Key Identifier"
        ):
            manager._validate_existing()

    def test_missing_server_ski_is_rejected(self):
        self._generate()
        ca_key = manager._load_key(manager.CA_KEY)

        self._rewrite_certificate(
            manager.SERVER_CERT,
            ca_key,
            x509.SubjectKeyIdentifier,
        )

        with self.assertRaises(
            x509.ExtensionNotFound
        ):
            manager._validate_existing()

    def test_incorrect_server_aki_is_rejected(self):
        self._generate()
        ca_key = manager._load_key(manager.CA_KEY)

        incorrect_aki = x509.AuthorityKeyIdentifier(
            key_identifier=b"\x00" * 20,
            authority_cert_issuer=None,
            authority_cert_serial_number=None,
        )

        self._rewrite_certificate(
            manager.SERVER_CERT,
            ca_key,
            x509.AuthorityKeyIdentifier,
            incorrect_aki,
        )

        with self.assertRaisesRegex(
            ValueError, "Server Authority Key Identifier"
        ):
            manager._validate_existing()


if __name__ == "__main__":
    unittest.main()
