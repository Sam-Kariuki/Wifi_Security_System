"""Cross-platform protection for server directories and private files."""

import os
import re
import subprocess
import stat
from pathlib import Path


def _windows_sid():
    result = subprocess.run(
        ["whoami", "/user", "/fo", "csv", "/nh"],
        capture_output=True,
        text=True,
        check=True,
    )
    match = re.search(r"(S-1-[0-9-]+)", result.stdout)
    if not match:
        raise RuntimeError("Could not determine the current Windows SID.")
    return match.group(1)


def _windows_acl(path, directory):
    sid = _windows_sid()
    command = [
        "icacls", str(path),
        "/inheritance:r",
        "/grant:r",
    ]

    if directory:
        command.extend([
            f"*{sid}:(OI)(CI)F",
            "*S-1-5-18:(OI)(CI)F",
        ])
    else:
        command.extend([
            f"*{sid}:F",
            "*S-1-5-18:F",
        ])

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as exc:
        raise PermissionError(
            "Could not execute Windows permission-management utility."
        ) from exc

    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "").strip()
        raise PermissionError(
            "Could not secure Windows permissions: " + detail[:300]
        )



def _is_reparse_point(path):
    """Detect symbolic links and Windows reparse points without following them."""
    try:
        metadata = path.lstat()
    except FileNotFoundError:
        return False

    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    attributes = getattr(metadata, "st_file_attributes", 0)
    return stat.S_ISLNK(metadata.st_mode) or bool(attributes & reparse_flag)


def secure_directory(path):
    path = Path(path).expanduser()

    if _is_reparse_point(path):
        raise ValueError("Protected directory cannot be a symbolic link or reparse point.")

    path.mkdir(parents=True, exist_ok=True)
    metadata = path.lstat()

    if _is_reparse_point(path) or not stat.S_ISDIR(metadata.st_mode):
        raise ValueError("Invalid protected directory.")

    if os.name == "nt":
        _windows_acl(path, True)
    else:
        os.chmod(path, 0o700)

    return path


def secure_private_file(path):
    path = Path(path).expanduser()

    if _is_reparse_point(path):
        raise ValueError("Private file cannot be a symbolic link or reparse point.")

    try:
        metadata = path.lstat()
    except FileNotFoundError as exc:
        raise ValueError("Private file is missing.") from exc

    if not stat.S_ISREG(metadata.st_mode):
        raise ValueError("Private file must be a regular file.")

    if os.name == "nt":
        _windows_acl(path, False)
    else:
        os.chmod(path, 0o600)

    return path
