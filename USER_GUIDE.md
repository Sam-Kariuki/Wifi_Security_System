# Wi-Fi Security Monitoring and Forensic Analysis System

## User Guide

**Project:** Wi-Fi Security Monitoring and Forensic Analysis for Unauthorized Device Detection
**Environment:** Kali Linux, Python 3, Flask, SQLite and Windows endpoint support
**Document date:** 12 December 2026


## 1. Purpose

This guide explains how an administrator or researcher can start and use the application, sign in, review discovered devices, investigate security events, manage device records, configure scheduled scanning and use cryptographic endpoint identity enrollment.

The application is a research prototype for network security monitoring and forensic analysis. It does not replace a wireless access point, firewall or network access-control system.

## 2. Requirements

- Kali Linux or another compatible Linux environment for the server.

- Python 3 and pip.

- The project source folder.

- Required Python packages listed in `requirements.txt`.

- Access to local network discovery information.

- A systemd user manager for the documented recurring scheduler.

- Permission to inspect the target network and its devices.

- A compatible Windows or Linux environment when using the endpoint agent.

Use the application only on networks and devices you own or are authorized to administer.

## 3. Start the Application

Open a terminal and move to the project directory:

```
cd "$HOME/Downloads/Year 4.2/2026 Project/Wifi_Security_System"
```

Activate the project virtual environment:

```
source .venv-kali/bin/activate
```

If dependencies have not yet been installed, install them with:

```
python -m pip install -r requirements.txt
```

Start the Flask application:

```
python app.py
```

Keep the terminal running while using the application. Open the local address printed by Flask in your browser. Stop the development server with `Ctrl+C` when finished.

**Security note:** The Flask development server is intended for local development and demonstration. Do not expose it to untrusted networks or treat it as a production deployment.

## 4. Sign In and Use the Dashboard

1. Open the application in your browser.

2. Sign in using an administrator account provisioned for the project.

3. Review the dashboard for recent device observations, security events and scan history.

4. Use the available navigation links to access scanning, device management, forensic investigation, administrator management and device identity enrollment.

5. Use **Logout** when your session is complete.

Do not share account credentials or active session information.

## 5. Scan and Review Devices

1. From the dashboard, select **Scan Network**.

2. The application checks the network discovery information available to the host.

3. Open **Device Management** to review discovered records.

4. Review the IP address, MAC address, hostname, manufacturer information where available, device status, authorization status, archive status and last-seen information.

5. Verify an unfamiliar device through an appropriate network administrator or device owner before making an authorization decision.

A device marked as potentially unauthorized is an item requiring review. This classification alone does not prove malicious activity.

Manufacturer information obtained from MAC-address OUI analysis is indicative only. It should not be treated as proof of device ownership or identity.

### 5.1 Recent Scan History

The dashboard's **Recent Scan History** section displays up to the 10 latest recorded scan runs.

The history includes:

- Scan run ID.

- Scan source, such as manual or scheduled.

- Scan status.

- Start time.

- Finish time.

- Number of devices observed.

- Failure details where available.

Scan timestamps are stored in UTC and displayed in East Africa Time (EAT).

A successful scan can legitimately report zero devices. A failed scan is displayed separately from a successful scan and does not represent a successful device count.

If no scan runs have been recorded, the dashboard displays an empty-history message.

### 5.2 Scheduled Scanning

The project includes `monitor/scheduled_scan.py` as a one-shot scanner. The recurring schedule is managed separately through a systemd user service and timer.

The validated Kali Linux MAIN deployment uses:

- Service: `wifi-security-main-scan.service`

- Timer: `wifi-security-main-scan.timer`

- Initial execution: approximately one minute after timer activation.

- Recurring interval: approximately every 15 minutes.

- Database: the MAIN project's SQLite database.

- Operational journal: the systemd user journal.

- Scanner log: `logs/scheduled_scan.log`.

The timer runs independently of the Flask web application. Closing the browser or stopping the Flask development server does not itself stop the systemd timer.

**Check the timer status:**

```
systemctl --user status wifi-security-main-scan.timer --no-pager -l
```

**Check the next scheduled execution:**

```
systemctl --user list-timers --all | grep wifi-security-main-scan
```

**Review recent scanner activity:**

```
journalctl --user -u wifi-security-main-scan.service -n 30 --no-pager
```

**Follow scanner activity as it occurs:**

```
journalctl --user -u wifi-security-main-scan.service -f
```

**Check whether the timer is enabled:**

```
systemctl --user is-enabled wifi-security-main-scan.timer
```

**Temporarily stop recurring scans:**

```
systemctl --user stop wifi-security-main-scan.timer
```

**Enable recurring scans again:**

```
systemctl --user enable --now wifi-security-main-scan.timer
```

**Disable recurring scans:**

```
systemctl --user disable --now wifi-security-main-scan.timer
```

The documented timer uses the project-specific MAIN service and database paths. If the project is installed in a different directory or uses a different virtual environment, the service configuration must be adjusted accordingly.

The timer depends on the systemd user manager remaining active, the host being awake and the network being available. A missed execution while the host is asleep is not guaranteed to be repeated automatically.

**Important:** Scheduled scanning provides periodic network discovery. It is not continuous packet capture or real-time wireless intrusion detection.

### 5.3 Discovery Limitation

Device discovery relies on information available to the host, including its local ARP table and network configuration.

Devices may not appear if they are inactive, outside the visible network segment or absent from the available discovery information.

## 6. Manage Device Records

The Device Management page provides administrator actions for device records.

- **Authorize Device:** Enter a verified device name and authorize the selected discovered device.

- **Deactivate Authorization:** Remove the device's current authorization classification.

- **Archive Device:** Archive an active device record from the current operational view.

- **Restore Device:** Restore an archived record where the option is available.

Authorization is an application-level classification. Archiving or deactivating authorization does not disconnect a device from Wi-Fi or block its network traffic.

Historical forensic observations are retained for investigation.

## 7. Review and Investigate Security Events

1. Open the dashboard's **Forensic Timeline**.

2. Review observations and security events in chronological order.

3. Select an event to open its investigation page.

4. Review the event details and related device information.

5. In the Event Management section, select an appropriate status: **Open**, **Under Investigation** or **Resolved**.

6. Save the update.

Keep investigation notes factual. Distinguish observed evidence from assumptions, and avoid describing an unknown device as malicious without supporting evidence.

Where an event report is available, use the report link on the relevant event investigation page to generate its forensic report.

Preserve generated reports according to the project's evidence-handling requirements.

## 8. Device Identity Enrollment

The device identity workflow provides cryptographic identity checks separate from MAC-address authorization.

The system supports administrator-issued enrollment invitations and eight-digit numeric enrollment codes.

### 8.1 Create an Enrollment Invitation

1. Open **Device Identity Enrollment** from the dashboard.

2. Select the required invitation lifetime.

3. Select **Generate Enrollment Invitation**.

4. Copy the generated invitation token.

5. Share it only with the intended endpoint operator through a secure channel.

The invitation is single-use and expires. It is displayed once. Do not place it in screenshots, reports, URLs, source control or public messages.

### 8.2 Create a Numeric Enrollment Code

1. Open **Device Identity Enrollment** using an administrator account.

2. Locate the numeric enrollment-code generation option.

3. Select the required validity period.

4. Generate the code.

5. Copy the displayed eight-digit code and provide it only to the intended endpoint operator through an appropriate secure channel.

Numeric enrollment codes are time-limited and single-use. The server stores a hash of the code rather than the plaintext code.

The enrollment process includes validation and controls against repeated invalid attempts. Do not share enrollment codes publicly or retain them in screenshots or source-control files.

### 8.3 Enroll an Endpoint

The endpoint operator uses the supported endpoint enrollment process and the invitation or numeric code to submit the endpoint's public identity information.

The endpoint generates and retains its private key locally. The private key must not be sent to the server or shared with another person.

A successful enrollment creates an identity in the **PENDING** state. Enrollment does not automatically approve or authorize the endpoint.

### 8.4 Approve a Pending Identity

1. Return to the Device Identity Enrollment page using an administrator account.

2. Review the pending identity, device name, public-key fingerprint, registration time and status.

3. Verify that the enrollment request is expected.

4. Select **Approve** for the intended identity.

The identity becomes active only after administrator approval. Status changes are recorded in the audit trail.

### 8.5 Identity Status and Authentication

The identity lifecycle includes:

- **PENDING:** Enrolled but awaiting administrator approval.

- **ACTIVE:** Approved and eligible for authentication.

- **SUSPENDED:** Temporarily prevented from authenticating.

- **REVOKED:** Permanently revoked; revocation is terminal.

Active endpoints prove possession of their private key by signing a short-lived server challenge. The server verifies the signature using the registered public key.

The challenge is single-use. Reusing a consumed challenge is rejected.

MAC address, IP address and hostname are supporting metadata. They are not cryptographic proof of identity.

Never disclose endpoint private keys or their passphrases.

## 9. Audit Records and Exports

Open **Device Management Audit** to review recorded administrative and identity-management actions.

Use the available search or filtering controls to narrow the records. Where provided, use the CSV or PDF export options to preserve an audit copy.

Audit records support accountability and investigation. Keep exported records secure and avoid altering original evidence.

### 9.1 Administrator Accounts and Invitations

Where administrator-management pages are enabled for your account, authorized administrators can review administrator accounts and manage supported account lifecycle actions.

The registration workflow uses administrator invitations with controlled expiry and single-use validation.

Only share an invitation with its intended recipient through an appropriate secure channel. Review account status and administrative audit records when investigating account-related activity.

Administrator account management should follow the project's access-management procedures. The current prototype does not implement a complete role-based administrator hierarchy; account-management permissions should therefore be reviewed carefully before deployment.

## 10. Evidence Handling and Good Practice

- Use the application only with appropriate authorization.

- Record the date, time and context of relevant observations.

- Verify unfamiliar devices before changing their status.

- Preserve original event information and exported reports.

- Restrict access to administrator accounts, invitation tokens and endpoint private keys.

- Do not treat a MAC address as proof of a device owner's identity.

- Do not interpret an alert as proof of an attack without corroborating evidence.

- Use test devices and isolated test data for demonstrations wherever possible.

- Protect the SQLite database and exported evidence from unauthorized modification.

The evidence-chain mechanism supports integrity verification for records covered by the chain. It does not independently establish the truth of an observation or replace formal evidence-handling procedures.

## 11. Troubleshooting

| **Issue** | **Suggested check** |
| :-: | :-: |
| Application does not start | Confirm that the virtual environment is active and dependencies are installed. Review the terminal error message. |
| Browser cannot open the application | Confirm that `python app.py` is still running and use the local address printed by Flask. |
| No devices appear after scanning | Check that the host is connected to the intended network and that local discovery information is available. |
| A device is unfamiliar | Verify its ownership and purpose before changing its authorization status. |
| Enrollment invitation is rejected | Check that it has not expired or already been used, and request a new invitation from an administrator. |
| Numeric enrollment code is rejected | Check that the code is correct, has not expired or already been consumed, and that the source has not reached its failed-attempt limit. |
| Endpoint authentication fails | Confirm that the identity is ACTIVE, the endpoint is using its matching private key, and the challenge has not expired or already been consumed. |
| Scheduled scans are not running | Check the timer status, whether it is enabled, the next trigger time and the systemd journal. Confirm that the host is awake and the user systemd manager is active. |
| A page or action is unavailable | Sign in with an account that has the required permissions and review the application terminal output. |

## 12. Known Limitations

- Discovery depends on locally available network information and may not identify every device.

- Device authorization and archiving are application records; they do not enforce Wi-Fi access restrictions.

- MAC addresses, IP addresses and hostnames can change or become unavailable.

- Vendor identification depends on available OUI information and may be uncertain for randomized or locally administered MAC addresses.

- Cryptographic endpoint identity is separate from network discovery; changes to network metadata may still affect initial device correlation.

- Scheduled scanning is periodic and is not continuous packet-level monitoring.

- Scheduled execution depends on the host, systemd user manager and network availability.

- The project is a research prototype and uses Flask's development server for local testing.

- The current prototype does not implement a complete role-based administrator hierarchy.

- Production deployment would require additional hardening, secure transport configuration, access-control review, secret management, operational monitoring and broader testing.

## 13. Shutdown

When finished, log out of the application and stop the Flask development server with `Ctrl+C` in the terminal.

The recurring systemd timer is independent of the Flask process. If recurring scans should stop, disable or stop the timer using the commands in Section 5.2.

Keep the project database, audit records, reports and cryptographic materials protected.
