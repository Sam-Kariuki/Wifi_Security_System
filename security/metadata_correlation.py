"""
Read-only forensic correlation of network observations and authenticated
endpoint metadata. Findings are investigative context, not proof of spoofing.
"""

def _value(record, index, key):
    if isinstance(record, dict):
        return record.get(key)
    try:
        return record[index]
    except (IndexError, TypeError):
        return None


def _clean(value):
    if value is None:
        return None
    value = str(value).strip()
    return value or None


def _same(left, right):
    return bool(left and right and left.casefold() == right.casefold())


def _observation(record):
    return {
        "id": _value(record, 0, "id"),
        "ip": _clean(_value(record, 1, "ip_address")),
        "mac": _clean(_value(record, 2, "mac_address")),
        "hostname": _clean(_value(record, 3, "hostname")),
        "timestamp": _clean(_value(record, 4, "observed_at")),
        "hostname_source": (
            _clean(_value(record, 5, "hostname_source")) or "unknown"
        ),
        "metadata_source": "Network discovery",
    }


def _authentication(record):
    return {
        "identity_id": _clean(_value(record, 0, "identity_id")),
        "device_name": _clean(_value(record, 1, "device_name")),
        "ip": _clean(_value(record, 2, "ip_address")),
        "mac": _clean(_value(record, 3, "mac_address")),
        "hostname": _clean(_value(record, 4, "hostname")),
        "timestamp": _clean(_value(record, 5, "verified_at")),
        "status": _clean(_value(record, 6, "status")),
        "hostname_source": "Endpoint-reported metadata",
        "metadata_source": "Successful Ed25519 authentication",
    }


def analyze_metadata_correlations(
    target_mac,
    observations,
    related_observations=(),
    authenticated_history=(),
):
    """
    Return read-only findings for a device's historical metadata.

    Observation tuple layout:
      id, ip, mac, hostname, observed_at, hostname_source

    Authentication tuple layout:
      identity_id, device_name, ip, mac, hostname, verified_at, status
    """
    target_mac = _clean(target_mac)
    target = [_observation(row) for row in observations]
    related = [_observation(row) for row in related_observations]

    target = [
        row for row in target
        if target_mac and _same(row["mac"], target_mac)
    ]

    # Scope cross-device comparisons to records connected to this
    # target device by a shared IP address or hostname. Do not allow
    # unrelated network observations to create findings on this page.
    target_ips = {
        row["ip"].casefold()
        for row in target
        if row["ip"]
    }
    target_hostnames = {
        row["hostname"].casefold()
        for row in target
        if row["hostname"]
    }

    relevant_related = [
        row for row in related
        if (
            (row["ip"] and row["ip"].casefold() in target_ips)
            or (
                row["hostname"]
                and row["hostname"].casefold() in target_hostnames
            )
        )
    ]

    all_rows = {
        (
            row["id"], row["ip"], row["mac"], row["hostname"],
            row["timestamp"], row["hostname_source"]
        ): row
        for row in target + relevant_related
    }
    all_rows = list(all_rows.values())

    findings = []
    seen = set()

    def add(kind, title, explanation, records):
        records = [row for row in records if row]
        key = (
            kind,
            tuple(sorted(
                (
                    row.get("timestamp") or "",
                    row.get("ip") or "",
                    row.get("mac") or "",
                    row.get("hostname") or "",
                    row.get("metadata_source") or "",
                )
                for row in records
            ))
        )
        if key in seen:
            return
        seen.add(key)
        findings.append({
            "kind": kind,
            "title": title,
            "explanation": explanation,
            "records": records,
        })

    # Same MAC observed with different IP addresses.
    ips = {}
    for row in target:
        if row["ip"]:
            ips.setdefault(row["ip"], []).append(row)
    if len(ips) > 1:
        add(
            "mac_ip_variation",
            "One MAC address observed with different IP addresses",
            "This may reflect DHCP reassignment, network changes, or "
            "historical address use. It does not establish device identity.",
            [row for group in ips.values() for row in group],
        )

    # Same MAC observed with different hostnames.
    hostnames = {}
    for row in target:
        if row["hostname"]:
            hostnames.setdefault(row["hostname"].casefold(), []).append(row)
    if len(hostnames) > 1:
        add(
            "mac_hostname_variation",
            "One MAC address observed with different hostnames",
            "Hostname changes can result from device configuration, naming "
            "services, or discovery differences. Hostnames are not proof "
            "of device identity.",
            [row for group in hostnames.values() for row in group],
        )

    # Same IP associated with different MAC addresses.
    by_ip = {}
    for row in all_rows:
        if row["ip"] and row["mac"]:
            by_ip.setdefault(row["ip"].casefold(), []).append(row)
    for ip, group in by_ip.items():
        if len({row["mac"].casefold() for row in group}) > 1:
            add(
                "ip_mac_variation",
                "One IP address associated with different MAC addresses",
                "This may reflect DHCP lease changes, address reuse, "
                "network transitions, or other ordinary network changes. "
                "It is not proof of spoofing.",
                group,
            )

    # Same hostname associated with different MAC addresses.
    by_hostname = {}
    for row in all_rows:
        if row["hostname"] and row["mac"]:
            by_hostname.setdefault(
                row["hostname"].casefold(), []
            ).append(row)
    for hostname, group in by_hostname.items():
        if len({row["mac"].casefold() for row in group}) > 1:
            add(
                "hostname_mac_variation",
                "One hostname associated with different MAC addresses",
                "Hostnames may be shared, reused, or resolved differently "
                "by network discovery services. This does not prove that "
                "the devices are the same.",
                group,
            )

    # Compare network observations with successfully authenticated metadata.
    auth_rows = [
        _authentication(row)
        for row in authenticated_history
    ]
    for observed in target:
        for authenticated in auth_rows:
            if authenticated["status"] != "ACTIVE":
                continue

            # Require at least one shared identifier before comparing.
            anchored = (
                _same(observed["mac"], authenticated["mac"])
                or _same(observed["ip"], authenticated["ip"])
                or _same(observed["hostname"], authenticated["hostname"])
            )
            if not anchored:
                continue

            differences = []
            for field, label in (
                ("mac", "MAC address"),
                ("ip", "IP address"),
                ("hostname", "hostname"),
            ):
                left = observed[field]
                right = authenticated[field]
                if left and right and not _same(left, right):
                    differences.append(label)

            if differences:
                add(
                    "authenticated_metadata_difference",
                    "Network observation differs from authenticated "
                    "endpoint metadata",
                    "The network-discovered values differ from metadata "
                    "reported during a successful Ed25519 authentication "
                    "for an ACTIVE identity. Differences in " +
                    ", ".join(differences) +
                    " require contextual review; endpoint metadata and "
                    "network observations are separate evidence sources.",
                    [observed, authenticated],
                )

    findings.sort(key=lambda item: (item["kind"], item["title"]))
    return {
        "finding_count": len(findings),
        "findings": findings,
        "scope_note": (
            "Read-only metadata correlation. Network observations are "
            "unauthenticated discovery data; endpoint metadata is recorded "
            "after successful Ed25519 authentication. Neither MAC, IP, nor "
            "hostname alone proves device identity. Findings do not change "
            "event severity, authorization, detection, or evidence records."
        ),
    }
