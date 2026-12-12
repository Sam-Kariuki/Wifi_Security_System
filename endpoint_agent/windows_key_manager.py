"""Windows-specific secure Ed25519 endpoint key management."""

import base64
import csv
import hashlib
import msvcrt
import os
import stat
import subprocess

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


def _is_reparse_point(path):
    info = os.lstat(path)
    attributes = getattr(info, "st_file_attributes", 0)
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    return bool(attributes & reparse_flag)


def _current_user_sid():
    result = subprocess.run(
        ["whoami", "/user", "/fo", "csv", "/nh"],
        capture_output=True,
        text=True,
        check=True,
    )

    rows = list(csv.reader(result.stdout.splitlines()))
    if not rows or len(rows[0]) < 2:
        raise RuntimeError("Could not determine the Windows account SID.")

    sid = rows[0][1].strip()
    if not sid.startswith("S-1-"):
        raise RuntimeError("Windows returned an invalid account SID.")

    return sid


def _secure_storage_acl(storage):
    sid = _current_user_sid()

    result = subprocess.run(
        [
            "icacls",
            str(storage),
            "/inheritance:r",
            "/grant:r",
            f"*{sid}:(OI)(CI)F",
            "*S-1-5-18:(OI)(CI)F",
        ],
        capture_output=True,
        text=True,
    )

    if result.returncode != 0:
        raise PermissionError(
            "Could not secure Windows key storage permissions: "
            + result.stderr[:300]
        )


def _prepare_storage(storage_dir):
    storage = Path(storage_dir or DEFAULT_STORAGE).expanduser()

    if storage.exists() and _is_reparse_point(storage):
        raise ValueError("Key storage directory cannot be a reparse point.")

    storage.mkdir(parents=True, exist_ok=True)

    if _is_reparse_point(storage) or not storage.is_dir():
        raise ValueError("Invalid key storage directory.")

    _secure_storage_acl(storage)
    return storage


@contextmanager
def _storage_lock(storage):
    lock_path = storage / LOCK_NAME

    if lock_path.exists() and _is_reparse_point(lock_path):
        raise ValueError("Invalid key manager lock file.")

    with open(lock_path, "a+b") as lock_file:
        lock_file.seek(0, os.SEEK_END)

        if lock_file.tell() == 0:
            lock_file.write(b"\0")
            lock_file.flush()
            os.fsync(lock_file.fileno())

        lock_file.seek(0)
        msvcrt.locking(lock_file.fileno(), msvcrt.LK_LOCK, 1)

        try:
            yield
        finally:
            lock_file.seek(0)
            msvcrt.locking(lock_file.fileno(), msvcrt.LK_UNLCK, 1)


def _atomic_create(path, data):
    """Create a new file without overwriting an existing destination."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY

    descriptor = os.open(path, flags, 0o600)

    try:
        with os.fdopen(descriptor, "wb") as file:
            file.write(data)
            file.flush()
            os.fsync(file.fileno())
    except Exception:
        path.unlink(missing_ok=True)
        raise


def _read_regular_file(path):
    if _is_reparse_point(path):
        raise ValueError("Key path cannot be a reparse point.")

    descriptor = os.open(path, os.O_RDONLY)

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
    """Generate an encrypted Ed25519 keypair without overwriting keys."""
    password = _validate_passphrase(passphrase)
    storage = _prepare_storage(storage_dir)

    private_path = storage / PRIVATE_KEY_NAME
    public_path = storage / PUBLIC_KEY_NAME

    with _storage_lock(storage):
        if private_path.exists() or public_path.exists():
            raise FileExistsError(
                "A key file already exists. Refusing to overwrite it."
            )

        private_key = Ed25519PrivateKey.generate()

        private_bytes = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.BestAvailableEncryption(
                password
            ),
        )

        public_bytes = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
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

    return {
        "public_key": public_bytes,
        "fingerprint": hashlib.sha256(public_bytes).hexdigest(),
        "private_key_path": str(private_path),
        "public_key_path": str(public_path),
        "private_key_permissions": "Windows ACL",
        "directory_permissions": "Windows ACL",
    }


def load_private_key(passphrase, storage_dir=None):
    """Load and validate the encrypted local Ed25519 private key."""
    password = _validate_passphrase(passphrase)
    storage = Path(storage_dir or DEFAULT_STORAGE).expanduser()

    if not storage.is_dir() or _is_reparse_point(storage):
        raise FileNotFoundError("Endpoint key storage directory not found.")

    private_path = storage / PRIVATE_KEY_NAME

    if not private_path.exists():
        raise FileNotFoundError("Endpoint private key not found.")

    private_data = _read_regular_file(private_path)

    key = serialization.load_pem_private_key(
        private_data,
        password=password,
    )

    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("Stored key is not an Ed25519 private key.")

    return key


def load_public_key(storage_dir=None):
    """Read and validate the locally stored public key."""
    storage = Path(storage_dir or DEFAULT_STORAGE).expanduser()

    if not storage.is_dir() or _is_reparse_point(storage):
        raise FileNotFoundError("Endpoint key storage directory not found.")

    public_path = storage / PUBLIC_KEY_NAME

    if not public_path.exists():
        raise FileNotFoundError("Endpoint public key not found.")

    encoded = _read_regular_file(public_path).decode("ascii").strip()
    public_bytes = base64.b64decode(encoded, validate=True)

    if len(public_bytes) != 32:
        raise ValueError("Invalid Ed25519 public key length.")

    return public_bytes


def sign_challenge(signed_message, passphrase, storage_dir=None):
    """Sign the complete server-generated authentication message."""
    if not isinstance(signed_message, bytes) or not signed_message:
        raise ValueError("Signed message must be non-empty bytes.")

    private_key = load_private_key(passphrase, storage_dir)
    return private_key.sign(signed_message)
