"""HTTPS client for endpoint enrollment and device authentication."""

import base64
import json
import ssl
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import (
    HTTPSHandler,
    Request,
    build_opener,
)

import sys

if sys.platform == "win32":
    from endpoint_agent.windows_key_manager import (
        load_public_key,
        sign_challenge,
    )
else:
    from endpoint_agent.key_manager import (
        load_public_key,
        sign_challenge,
    )


REQUEST_TIMEOUT = 10
MAX_RESPONSE_BYTES = 65536

ENROLLMENT_PATH = "/api/v1/device-enrollment"
CHALLENGE_PATH = "/api/v1/device-authentication/challenge"
VERIFY_PATH = "/api/v1/device-authentication/verify"

ALLOWED_METADATA = {
    "mac_address",
    "hostname",
    "os_name",
    "os_version",
}


class EndpointClientError(Exception):
    """Base exception for endpoint client failures."""


class EndpointAPIError(EndpointClientError):
    """An HTTP API request was rejected."""

    def __init__(self, status_code, message):
        self.status_code = status_code
        self.message = message
        super().__init__(
            f"Server rejected request (HTTP {status_code}): {message}"
        )


def _validate_server_url(server_url):
    if not isinstance(server_url, str) or not server_url.strip():
        raise ValueError("A server URL is required.")

    parsed = urlsplit(server_url.strip())

    if (
        parsed.scheme.lower() != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError(
            "Server URL must use HTTPS and must not contain credentials, "
            "a query string, or a fragment."
        )

    try:
        parsed.port
    except ValueError as exc:
        raise ValueError("Invalid server URL port.") from exc

    return server_url.strip().rstrip("/")


def _build_opener(ca_file=None):
    try:
        context = ssl.create_default_context(cafile=ca_file)
        context.check_hostname = True
        context.verify_mode = ssl.CERT_REQUIRED
    except (OSError, ssl.SSLError, ValueError) as exc:
        raise EndpointClientError(
            "Could not initialize certificate-verified TLS."
        ) from exc

    return build_opener(HTTPSHandler(context=context))


def _post_json(server_url, path, payload, timeout, ca_file=None):
    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not 1 <= timeout <= 60
    ):
        raise ValueError("Timeout must be between 1 and 60 seconds.")

    base_url = _validate_server_url(server_url)
    opener = _build_opener(ca_file)

    try:
        body = json.dumps(
            payload,
            separators=(",", ":"),
            ensure_ascii=True
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ValueError("Request data is not valid JSON.") from exc

    request = Request(
        base_url + path,
        data=body,
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
            "Cache-Control": "no-store",
        },
        method="POST",
    )

    try:
        with opener.open(request, timeout=timeout) as response:
            status = response.status
            raw = response.read(MAX_RESPONSE_BYTES + 1)

    except HTTPError as exc:
        status = exc.code
        raw = exc.read(MAX_RESPONSE_BYTES + 1)

    except (URLError, TimeoutError, OSError, ssl.SSLError) as exc:
        raise EndpointClientError(
            "Could not securely communicate with the server."
        ) from exc

    if len(raw) > MAX_RESPONSE_BYTES:
        raise EndpointClientError("Server response exceeded the size limit.")

    try:
        result = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise EndpointClientError(
            "Server returned an invalid JSON response."
        ) from exc

    if not isinstance(result, dict):
        raise EndpointClientError(
            "Server response must be a JSON object."
        )

    if not 200 <= status < 300:
        message = result.get("error", "Request rejected.")

        if not isinstance(message, str):
            message = "Request rejected."

        raise EndpointAPIError(status, message[:200])

    return result


def enroll_device(
    server_url,
    invitation_token,
    device_name,
    storage_dir=None,
    timeout=REQUEST_TIMEOUT,
    ca_file=None,
):
    """
    Submit the endpoint public key using a one-time invitation.

    The server registers the endpoint as PENDING.
    Administrator approval is still required.
    """
    if (
        not isinstance(invitation_token, str)
        or not 32 <= len(invitation_token) <= 128
        or not invitation_token.isascii()
    ):
        raise ValueError("Invalid enrollment invitation token.")

    if not isinstance(device_name, str):
        raise ValueError("Device name must be text.")

    device_name = device_name.strip()

    if not 1 <= len(device_name) <= 100:
        raise ValueError("Device name must contain 1–100 characters.")

    public_key = load_public_key(storage_dir)

    payload = {
        "invitation_token": invitation_token,
        "public_key": base64.b64encode(public_key).decode("ascii"),
        "device_name": device_name,
    }

    result = _post_json(
        server_url,
        ENROLLMENT_PATH,
        payload,
        timeout,
        ca_file,
    )

    if (
        result.get("success") is not True
        or not isinstance(result.get("identity_id"), str)
        or result.get("status") != "PENDING"
    ):
        raise EndpointClientError(
            "Server did not return a valid pending enrollment."
        )

    return {
        "identity_id": result["identity_id"],
        "fingerprint": result.get("fingerprint"),
        "status": result["status"],
        "message": result.get("message", ""),
    }



def enroll_device_with_code(
    server_url,
    enrollment_code,
    device_name,
    storage_dir=None,
    timeout=REQUEST_TIMEOUT,
    ca_file=None,
):
    """
    Enroll an endpoint using an administrator-issued numeric code.

    The server registers the endpoint as PENDING.
    Administrator approval is still required.
    The endpoint private key is never transmitted.
    """
    if (
        not isinstance(enrollment_code, str)
        or len(enrollment_code) != 8
        or not enrollment_code.isascii()
        or not enrollment_code.isdigit()
    ):
        raise ValueError("Enrollment code must contain exactly eight digits.")

    if not isinstance(device_name, str):
        raise ValueError("Device name must be text.")

    device_name = device_name.strip()

    if not 1 <= len(device_name) <= 100:
        raise ValueError("Device name must contain 1–100 characters.")

    public_key = load_public_key(storage_dir)

    payload = {
        "enrollment_code": enrollment_code,
        "public_key": base64.b64encode(public_key).decode("ascii"),
        "device_name": device_name,
    }

    result = _post_json(
        server_url,
        "/api/v1/device-enrollment/code",
        payload,
        timeout,
        ca_file,
    )

    if (
        result.get("success") is not True
        or not isinstance(result.get("identity_id"), str)
        or result.get("status") != "PENDING"
    ):
        raise EndpointClientError(
            "Server did not return a valid pending enrollment."
        )

    return {
        "identity_id": result["identity_id"],
        "fingerprint": result.get("fingerprint"),
        "status": result["status"],
        "message": result.get("message", ""),
    }


def authenticate_device(
    server_url,
    identity_id,
    passphrase,
    metadata=None,
    storage_dir=None,
    timeout=REQUEST_TIMEOUT,
    ca_file=None,
):
    """
    Perform challenge-response authentication with the server.

    The private key remains on the endpoint and is never transmitted.
    """
    if (
        not isinstance(identity_id, str)
        or not identity_id
        or len(identity_id) > 64
    ):
        raise ValueError("Invalid device identity.")

    if metadata is None:
        metadata = {}

    if not isinstance(metadata, dict):
        raise ValueError("Metadata must be a dictionary.")

    if set(metadata) - ALLOWED_METADATA:
        raise ValueError("Unsupported endpoint metadata field.")

    clean_metadata = {}

    for key, value in metadata.items():
        if (
            not isinstance(value, str)
            or len(value) > 255
            or not value.isprintable()
        ):
            raise ValueError(f"Invalid metadata value: {key}")

        clean_metadata[key] = value

    challenge_result = _post_json(
        server_url,
        CHALLENGE_PATH,
        {"identity_id": identity_id},
        timeout,
        ca_file,
    )

    if (
        challenge_result.get("success") is not True
        or challenge_result.get("identity_id") != identity_id
    ):
        raise EndpointClientError(
            "Server returned an invalid authentication challenge."
        )

    challenge_id = challenge_result.get("challenge_id")
    encoded_challenge = challenge_result.get("challenge")
    encoded_message = challenge_result.get("signed_message")

    if not all(
        isinstance(value, str) and value
        for value in (
            challenge_id,
            encoded_challenge,
            encoded_message,
        )
    ):
        raise EndpointClientError(
            "Authentication challenge is incomplete."
        )

    if len(challenge_id) > 64:
        raise EndpointClientError("Invalid challenge identifier.")

    try:
        challenge = base64.b64decode(
            encoded_challenge,
            validate=True
        )
        signed_message = base64.b64decode(
            encoded_message,
            validate=True
        )
    except (ValueError, TypeError) as exc:
        raise EndpointClientError(
            "Server returned invalid challenge encoding."
        ) from exc

    if len(challenge) != 32 or not signed_message:
        raise EndpointClientError(
            "Server returned invalid challenge data."
        )

    # Sign the exact message supplied by the server.
    # The encrypted private key is accessed locally only.
    signature = sign_challenge(
        signed_message,
        passphrase,
        storage_dir
    )

    verification_payload = {
        "identity_id": identity_id,
        "challenge_id": challenge_id,
        "challenge": encoded_challenge,
        "signature": base64.b64encode(signature).decode("ascii"),
        "metadata": clean_metadata,
    }

    verification_result = _post_json(
        server_url,
        VERIFY_PATH,
        verification_payload,
        timeout,
        ca_file,
    )

    if (
        verification_result.get("authenticated") is not True
        or verification_result.get("identity_id") != identity_id
    ):
        raise EndpointClientError(
            "Server did not confirm endpoint authentication."
        )

    return {
        "authenticated": True,
        "identity_id": identity_id,
        "verified_at": verification_result.get("verified_at"),
    }
