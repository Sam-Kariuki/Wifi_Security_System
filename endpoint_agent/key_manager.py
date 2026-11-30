"""
Secure endpoint Ed25519 key management.

Private keys are encrypted and retained locally.
Only public keys should be submitted for server enrollment.
"""

import base64
import fcntl
import hashlib
import os
import stat

from contextlib import contextmanager
from pathlib import Path
from uuid import uuid4

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey
)


DEFAULT_STORAGE = Path.home() / ".wifi-security-agent"
PRIVATE_KEY_NAME = "device_private_key.pem"
PUBLIC_KEY_NAME = "device_public_key.pub"
LOCK_NAME = ".key_manager.lock"


def _validate_passphrase(passphrase):
    if not isinstance(passphrase, str):
        raise ValueError("Passphrase must be text.")

    if len(passphrase) < 12:
        raise ValueError("Passphrase must contain at least 12 characters.")

    if len(passphrase) > 1024:
        raise ValueError("Passphrase is too long.")

    return passphrase.encode("utf-8")


def _prepare_storage(storage_dir):
    storage = Path(storage_dir or DEFAULT_STORAGE).expanduser()

    if storage.is_symlink():
        raise ValueError("Key storage directory cannot be a symlink.")

    storage.mkdir(parents=True, exist_ok=True, mode=0o700)

    if storage.is_symlink() or not storage.is_dir():
        raise ValueError("Invalid key storage directory.")

    os.chmod(storage, 0o700)

    return storage


@contextmanager
def _storage_lock(storage):
    lock_path = storage / LOCK_NAME
    flags = os.O_CREAT | os.O_RDWR

    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW

    descriptor = os.open(lock_path, flags, 0o600)

    try:
        info = os.fstat(descriptor)

        if not stat.S_ISREG(info.st_mode):
            raise ValueError("Invalid key manager lock file.")

        os.fchmod(descriptor, 0o600)
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        yield
    finally:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_UN)
        finally:
            os.close(descriptor)


def _atomic_create(path, data):
    """
    Create a file without replacing an existing destination.
    A hard-link operation provides atomic no-overwrite behavior.
    """
    temporary = path.with_name(path.name + "." + uuid4().hex + ".tmp")

    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL

    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW

    descriptor = os.open(temporary, flags, 0o600)

    try:
        with os.fdopen(descriptor, "wb") as file:
            file.write(data)
            file.flush()
            os.fsync(file.fileno())

        os.link(temporary, path, follow_symlinks=False)

        directory_fd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)

    finally:
        temporary.unlink(missing_ok=True)


def _read_regular_file(path):
    flags = os.O_RDONLY

    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW

    descriptor = os.open(path, flags)

    try:
        info = os.fstat(descriptor)

        if not stat.S_ISREG(info.st_mode):
            raise ValueError("Key path is not a regular file.")

        with os.fdopen(descriptor, "rb") as file:
            descriptor = -1
            return file.read()
    finally:
        if descriptor != -1:
            os.close(descriptor)


def generate_device_keypair(passphrase, storage_dir=None):
    """
    Generate an encrypted Ed25519 keypair.

    Existing key material is never overwritten.
    Returns public key information only.
    """
    password = _validate_passphrase(passphrase)
    storage = _prepare_storage(storage_dir)

    private_path = storage / PRIVATE_KEY_NAME
    public_path = storage / PUBLIC_KEY_NAME

    with _storage_lock(storage):
        if os.path.lexists(private_path) or os.path.lexists(public_path):
            raise FileExistsError(
                "A key file already exists. Refusing to overwrite it."
            )

        private_key = Ed25519PrivateKey.generate()

        private_bytes = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.BestAvailableEncryption(
                password
            )
        )

        public_bytes = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw
        )

        public_export = (
            base64.b64encode(public_bytes).decode("ascii") + "\n"
        ).encode("ascii")

        _atomic_create(private_path, private_bytes)

        try:
            _atomic_create(public_path, public_export)
        except Exception:
            private_path.unlink(missing_ok=True)
            raise

    fingerprint = hashlib.sha256(public_bytes).hexdigest()

    return {
        "public_key": public_bytes,
        "fingerprint": fingerprint,
        "private_key_path": str(private_path),
        "public_key_path": str(public_path),
        "private_key_permissions": oct(
            private_path.stat().st_mode & 0o777
        ),
        "directory_permissions": oct(
            storage.stat().st_mode & 0o777
        )
    }


def load_private_key(passphrase, storage_dir=None):
    """Load and validate the encrypted local Ed25519 private key."""
    password = _validate_passphrase(passphrase)
    storage = Path(storage_dir or DEFAULT_STORAGE).expanduser()

    if storage.is_symlink() or not storage.is_dir():
        raise FileNotFoundError("Endpoint key storage directory not found.")

    private_path = storage / PRIVATE_KEY_NAME

    if not os.path.lexists(private_path):
        raise FileNotFoundError("Endpoint private key not found.")

    private_data = _read_regular_file(private_path)

    permissions = stat.S_IMODE(private_path.stat().st_mode)

    if permissions & 0o077:
        raise PermissionError("Private key permissions are too broad.")

    key = serialization.load_pem_private_key(
        private_data,
        password=password
    )

    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("Stored key is not an Ed25519 private key.")

    return key


def load_public_key(storage_dir=None):
    """Read and validate the locally stored public key."""
    storage = Path(storage_dir or DEFAULT_STORAGE).expanduser()

    if storage.is_symlink() or not storage.is_dir():
        raise FileNotFoundError("Endpoint key storage directory not found.")

    public_path = storage / PUBLIC_KEY_NAME

    if not os.path.lexists(public_path):
        raise FileNotFoundError("Endpoint public key not found.")

    encoded = _read_regular_file(public_path).decode("ascii").strip()

    public_bytes = base64.b64decode(encoded, validate=True)

    if len(public_bytes) != 32:
        raise ValueError("Invalid Ed25519 public key length.")

    return public_bytes


def sign_challenge(signed_message, passphrase, storage_dir=None):
    """Sign the complete server-generated authentication message."""
    if not isinstance(signed_message, bytes):
        raise ValueError("Signed message must be bytes.")

    if not signed_message:
        raise ValueError("Signed message cannot be empty.")

    private_key = load_private_key(passphrase, storage_dir)

    return private_key.sign(signed_message)
