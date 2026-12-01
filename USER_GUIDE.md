# Wi-Fi Security Monitoring and Forensic Analysis System
## User Guide

**Project:** Wi-Fi Security Monitoring and Forensic Analysis for Unauthorized Device Detection
**Environment:** Kali Linux, Python 3, Flask and SQLite
**Document date:** 30 November 2026

---

## 1. Purpose

This guide explains how an administrator or researcher can start the application, sign in, review discovered devices, investigate security events, manage device records, and use cryptographic endpoint identity enrollment.

The application is a research prototype for monitoring and forensic analysis. It does not replace a wireless access point, firewall, or network access-control system.

## 2. Requirements

- Kali Linux or another compatible Linux environment.
- Python 3 and pip.
- The project source folder.
- Required Python packages listed in `requirements.txt`.
- Permission to inspect the local network and its device-discovery information.

Use the application only on networks and devices you own or are authorized to administer.

## 3. Start the application

Open a terminal and move to the project directory:

```bash
cd "$HOME/Downloads/Year 4.2/2026 Project/Wifi_Security_System"
```

Activate the project virtual environment:

```bash
source .venv-kali/bin/activate
```

If dependencies have not yet been installed, install them with:

```bash
python -m pip install -r requirements.txt
```

Start the Flask application:

```bash
python app.py
```

Keep the terminal running while using the application. Open the local address printed by Flask in your browser. Stop the development server with `Ctrl+C` when finished.

**Security note:** The Flask development server is intended for local development and demonstration. Do not expose it to untrusted networks or treat it as a production deployment.

## 4. Sign in and dashboard

1. Open the application in your browser.
2. Sign in using an administrator account provisioned for the project.
3. The dashboard provides access to network scanning, the forensic timeline, device identity enrollment, and device management.
4. Use **Logout** when your session is complete.

Do not share account credentials or active session information.

## 5. Scan and review devices

1. From the dashboard, select **Scan Network**.
2. The application checks the available local network discovery information and updates its device observations.
3. Open **Device Management** to review discovered records.
4. Review the IP address, MAC address, hostname, device status, authorization status, archive status, and last-seen information.
5. Verify an unfamiliar device through an appropriate network administrator or device owner before making an authorization decision.

A device marked as potentially unauthorized is an item requiring review. This classification alone does not prove malicious activity.

### 5.1 Recent scan history

The dashboard's **Recent Scan History** section displays up to the 10 latest recorded scan runs. The history includes the run ID, source (manual or scheduled), status, start time, finish time, number of devices observed, and failure details where available.

Scan timestamps are stored in UTC and displayed in East Africa Time (EAT). A successful scan can legitimately report zero devices. A failed scan is shown separately from a successful scan and does not report a successful device count.

If no scan runs have been recorded, the dashboard displays an empty-history message. The table headings appear when scan records are available.

### 5.2 Scheduled scanning

The project includes `monitor/scheduled_scan.py` as a one-shot scheduled-scan entry point. An external scheduler can invoke this script when recurring scans are required. Each invocation records a scheduled scan run and writes operational messages to `logs/scheduled_scan.log`.

The script does not install or activate a recurring schedule by itself. Configure an external scheduler only after reviewing the target environment, authorization, scan interval, and logging requirements.

**Discovery limitation:** Device discovery relies on information available to the host, including its local ARP table. Devices may not appear if they are inactive, outside the visible network segment, or absent from the available discovery information.

## 6. Manage device records

The Device Management page provides administrator actions for device records:

- **Authorize Device:** Enter a verified device name and authorize the selected discovered device.
- **Deactivate Authorization:** Remove the device's current authorization classification.
- **Archive Device:** Archive an active device record from the current operational view.
- **Restore Device:** Restore an archived record where the option is available.

Authorization is an application-level classification. Archiving or deactivating authorization does **not** disconnect a device from Wi-Fi or block its network traffic. Historical forensic observations are retained for investigation.

## 7. Review and investigate security events

1. Open the dashboard's **Forensic Timeline**.
2. Review observations and security events in chronological order.
3. Select an event to open its investigation page.
4. Review the event details and related device information.
5. In the Event Management section, select an appropriate status: **Open**, **Under Investigation**, or **Resolved**.
6. Save the update.

Keep investigation notes factual. Distinguish observed evidence from assumptions, and avoid describing an unknown device as malicious without supporting evidence.

Where an event report is available, use the report link on the relevant event investigation page to generate its forensic report. Preserve generated reports according to the project's evidence-handling requirements.

## 8. Device identity enrollment

The device identity workflow provides cryptographic identity checks separate from MAC-address authorization.

### 8.1 Create an enrollment invitation

1. Open **Device Identity Enrollment** from the dashboard.
2. Select the required invitation lifetime.
3. Select **Generate Enrollment Invitation**.
4. Copy the generated invitation token and share it only with the intended endpoint operator through a secure channel.

The invitation is single-use and expires. It is displayed once; do not place it in screenshots, reports, URLs, source control, or public messages.

### 8.2 Enroll an endpoint

The endpoint operator uses the enrollment process and invitation to submit the endpoint's public identity information. The endpoint's private key must remain on that endpoint and must not be sent to the server or shared.

A successful enrollment creates a **PENDING** identity. Enrollment does not automatically approve or authorize the endpoint.

### 8.3 Approve a pending identity

1. Return to the Device Identity Enrollment page using an administrator account.
2. Review the pending identity, device name, public-key fingerprint, registration time, and status.
3. Verify that the request is expected.
4. Select **Approve** for the intended identity.

The identity becomes active only after administrator approval. Status changes are recorded in the audit trail.

### 8.4 Identity status and authentication

The identity lifecycle includes **PENDING**, **ACTIVE**, **SUSPENDED**, and **REVOKED** states. Revocation is terminal. Active endpoints prove possession of their private key by signing a short-lived server challenge. The server verifies the signature using the registered public key.

MAC address, IP address, and hostname are supporting metadata; they are not cryptographic proof of identity. Never disclose endpoint private keys or their passphrases.

## 9. Audit records and exports

Open **Device Management Audit** to review recorded administrative and identity-management actions. Use the available search or filtering controls to narrow the records. Where provided, use the CSV or PDF export options to preserve an audit copy.

Audit records support accountability and investigation. Keep exported records secure and avoid altering original evidence.

### 9.1 Administrator accounts and invitations

Where the administrator-management pages are enabled for your account, authorized administrators can review administrator accounts and manage supported account lifecycle actions. The registration workflow uses administrator invitations with controlled expiry and single-use validation.

Only share an invitation with its intended recipient through an appropriate secure channel. Review account status and administrative audit records when investigating account-related activity. Deactivating an administrator account should be performed only by an authorized administrator and in accordance with the project's access-management procedures.

## 10. Evidence handling and good practice

- Use the application only with appropriate authorization.
- Record the date, time, and context of relevant observations.
- Verify unfamiliar devices before changing their status.
- Preserve original event information and exported reports.
- Restrict access to administrator accounts, invitation tokens, and endpoint private keys.
- Do not treat a MAC address as proof of a device owner's identity.
- Do not interpret an alert as proof of an attack without corroborating evidence.
- Use test devices and isolated test data for demonstrations wherever possible.

## 11. Troubleshooting

| Issue | Suggested check |
|---|---|
| Application does not start | Confirm that the virtual environment is active and dependencies are installed. Review the terminal error message. |
| Browser cannot open the application | Confirm that `python app.py` is still running and use the local address printed by Flask. |
| No devices appear after scanning | Check that the host is connected to the intended network and that local discovery information is available. |
| A device is unfamiliar | Verify its ownership and purpose before changing its authorization status. |
| Enrollment invitation is rejected | Check that it has not expired or already been used, and request a new invitation from an administrator. |
| Endpoint authentication fails | Confirm that the identity is active, the endpoint is using its matching private key, and the challenge has not expired or already been used. |
| A page or action is unavailable | Sign in with an account that has the required administrator permissions and review the application terminal output. |

## 12. Known limitations

- Discovery depends on locally available network information and may not identify every device.
- Device authorization and archiving are application records; they do not enforce Wi-Fi access restrictions.
- The project is a research prototype and uses Flask's development server for local testing.
- A production deployment would require additional deployment hardening, secure transport configuration, access-control review, secret management, operational monitoring, and broader testing.

## 13. Shutdown

When finished, log out of the application and stop the Flask development server with `Ctrl+C` in the terminal. Keep the project database, audit records, reports, and cryptographic materials protected.
