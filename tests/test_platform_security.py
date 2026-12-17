from types import SimpleNamespace

import pytest

from security import platform_security


def test_windows_sid_is_extracted_from_whoami_csv(monkeypatch):
    calls = []

    def fake_run(command, **kwargs):
        calls.append(command)
        return SimpleNamespace(
            stdout='"DOMAIN\\user","S-1-5-21-123456-789012-345678-1001"\n',
            stderr="",
            returncode=0,
        )

    monkeypatch.setattr(platform_security.subprocess, "run", fake_run)

    sid = platform_security._windows_sid()

    assert sid == "S-1-5-21-123456-789012-345678-1001"
    assert calls == [["whoami", "/user", "/fo", "csv", "/nh"]]


def test_windows_sid_rejects_output_without_sid(monkeypatch):
    monkeypatch.setattr(
        platform_security.subprocess,
        "run",
        lambda *args, **kwargs: SimpleNamespace(
            stdout='"DOMAIN\\user","Not-A-SID"\n',
            stderr="",
            returncode=0,
        ),
    )

    with pytest.raises(RuntimeError, match="Could not determine"):
        platform_security._windows_sid()


@pytest.mark.parametrize(
    ("directory", "expected_grants"),
    [
        (
            True,
            [
                "*S-1-5-21-123456-789012-345678-1001:(OI)(CI)F",
                "*S-1-5-18:(OI)(CI)F",
            ],
        ),
        (
            False,
            [
                "*S-1-5-21-123456-789012-345678-1001:F",
                "*S-1-5-18:F",
            ],
        ),
    ],
)
def test_windows_acl_builds_restricted_acl_command(
    monkeypatch, tmp_path, directory, expected_grants
):
    path = tmp_path / ("protected-directory" if directory else "private-file")
    calls = []

    monkeypatch.setattr(
        platform_security,
        "_windows_sid",
        lambda: "S-1-5-21-123456-789012-345678-1001",
    )

    def fake_run(command, **kwargs):
        calls.append((command, kwargs))
        return SimpleNamespace(stdout="", stderr="", returncode=0)

    monkeypatch.setattr(platform_security.subprocess, "run", fake_run)

    platform_security._windows_acl(path, directory)

    command, kwargs = calls[0]
    assert command[:3] == ["icacls", str(path), "/inheritance:r"]
    assert command[3] == "/grant:r"
    assert command[4:] == expected_grants
    assert kwargs["check"] is False
    assert kwargs["capture_output"] is True
    assert kwargs["text"] is True


def test_windows_acl_raises_when_icacls_fails(monkeypatch, tmp_path):
    monkeypatch.setattr(platform_security, "_windows_sid", lambda: "S-1-5-21-1001")
    monkeypatch.setattr(
        platform_security.subprocess,
        "run",
        lambda *args, **kwargs: SimpleNamespace(
            stdout="Access is denied.",
            stderr="",
            returncode=1,
        ),
    )

    with pytest.raises(PermissionError, match="Access is denied"):
        platform_security._windows_acl(tmp_path / "secret", False)


def test_windows_acl_wraps_missing_permission_utility(monkeypatch, tmp_path):
    monkeypatch.setattr(platform_security, "_windows_sid", lambda: "S-1-5-21-1001")

    def failed_run(*args, **kwargs):
        raise FileNotFoundError("icacls not found")

    monkeypatch.setattr(platform_security.subprocess, "run", failed_run)

    with pytest.raises(PermissionError, match="permission-management utility"):
        platform_security._windows_acl(tmp_path / "secret", False)
