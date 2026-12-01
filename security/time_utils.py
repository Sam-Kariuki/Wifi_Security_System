"""Centralized UTC storage and East Africa Time display utilities."""

from datetime import datetime, timezone
from zoneinfo import ZoneInfo

UTC = timezone.utc
EAT = ZoneInfo("Africa/Nairobi")


def utc_now():
    """Return the current timezone-aware UTC datetime."""
    return datetime.now(UTC)


def utc_timestamp(value=None):
    """Return a consistent ISO-8601 UTC timestamp."""
    value = value or utc_now()

    if value.tzinfo is None:
        raise ValueError("UTC timestamps must be timezone-aware.")

    return value.astimezone(UTC).isoformat(timespec="seconds")


def format_eat(value, include_zone=True):
    """
    Convert a timestamp to East Africa Time for display.

    Legacy naive timestamps are interpreted as EAT because the
    application host was configured to use Africa/Nairobi.
    Stored database values are never modified.
    """
    if value is None or value == "":
        return "—"

    try:
        parsed = value if isinstance(value, datetime) else datetime.fromisoformat(
            str(value).strip().replace("Z", "+00:00")
        )

        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=EAT)

        converted = parsed.astimezone(EAT)

        suffix = " EAT" if include_zone else ""
        return converted.strftime("%d %b %Y, %H:%M:%S") + suffix

    except (TypeError, ValueError, OverflowError):
        return str(value)
