# Wi-Fi Security Monitoring and Forensic Analysis System
## Demonstration Guide

**Project:** Wi-Fi Security Monitoring and Forensic Analysis for Unauthorized Device Detection
**Demonstration environment:** Kali Linux, Python 3, Flask and SQLite
**Document date:** 30 November 2026
**Suggested duration:** 10–15 minutes

---

## 1. Demonstration objective

This demonstration presents the main workflows of the Wi-Fi Security Monitoring and Forensic Analysis System. It shows how an administrator can review discovered devices, identify devices that are not yet authorized in the application, investigate recorded security events, and manage cryptographic endpoint identities.

The system is a research prototype. It records and presents monitoring information; it does not block devices from connecting to Wi-Fi or replace router, firewall, or network access-control functions.

## 2. Preparation checklist

Before the presentation:

- Use a project copy and a test network or isolated demonstration environment that you own or are authorized to administer.
- Confirm that the project virtual environment and required dependencies are available.
- Confirm that the application database contains suitable demonstration records.
- Confirm that a valid administrator account is available. Do not display or include passwords in presentation material.
- Confirm that the application starts and that the browser can reach the local Flask address.
- Prepare an endpoint identity demonstration only if the enrollment workflow and endpoint are already configured.
- Keep invitation tokens, private keys, passwords, and other credentials out of screenshots, recordings, and reports.
- Close unrelated applications and remove personal information from the desktop.

Do not reset or delete the project database to prepare the demonstration. Use a separate test database or pre-existing test records where new test data is needed.

## 3. Suggested presentation sequence

### Step 1: Introduce the project

Explain the problem being addressed: administrators need a way to observe devices visible to a local network, record potentially unauthorized devices, and preserve information that supports later investigation.

Briefly describe the main components:

- Flask web application and dashboard.
- Local network device discovery.
- SQLite storage for device records and security events.
- Device authorization and event investigation.
- Forensic timeline and report generation.
- Cryptographic endpoint identity enrollment and authentication.

### Step 2: Start the application

Open a terminal and enter the project directory:

```bash
cd "$HOME/Downloads/Year 4.2/2026 Project/Wifi_Security_System"
```

Activate the virtual environment and start the application:

```bash
source .venv-kali/bin/activate
python app.py
```

Keep the terminal open while demonstrating the application. Open the local address printed by Flask in the browser. Use the local development environment only; do not expose the development server to an untrusted network.

### Step 3: Sign in and present the dashboard

- Sign in using the prepared administrator account.
- Point out the dashboard's main monitoring information and navigation.
- Identify the network scan, recent scan history, forensic timeline, device identity enrollment, and device management areas.
- Explain that the dashboard provides an overview and links to the main workflows.
- Point out that recent scan history records the scan source, status, timestamps, and device count.

### Step 4: Demonstrate device discovery

- Select the network scan control.
- Allow the application to perform its configured local discovery.
- Review the devices and the information displayed, such as IP address, MAC address, hostname, and authorization classification.
- Explain that devices not found in the application's authorized-device records may be flagged for review.
- Emphasize that an unfamiliar device is not automatically proof of malicious activity.

Discovery depends on information available to the host and may not find every device on a network.

### Step 5: Present recent scan history

- Return to the dashboard and locate the Recent Scan History table.
- Explain the distinction between manual and scheduled scan sources and the success or failure status.
- Point out that timestamps are displayed in East Africa Time (EAT), while timestamps are stored consistently in UTC.
- Explain that a successful scan can legitimately report zero observed devices and that failed runs retain an error summary.
- If no scan history is available in the prepared environment, explain the table and use prepared test records rather than triggering an unplanned live scan.

The scheduled scanner is a one-shot entry point intended to be invoked by an external scheduler; do not describe it as an already-running recurring service.

### Step 6: Demonstrate device management

- Open the device management page.
- Show the device records and their authorization and archive status.
- Explain the difference between authorizing a device in the application and enforcing network access.
- If using a prepared test record, demonstrate the appropriate available administrative action.
- Explain that archiving preserves a record's historical context and does not disconnect a device.

Avoid changing real devices during the presentation unless the action has been explicitly approved.

### Step 7: Demonstrate security event investigation

- Open a prepared security event from the dashboard or event list.
- Show its recorded details and related device information.
- Explain the event status options: Open, Under Investigation, and Resolved.
- If appropriate, update a demonstration event and save the change.
- Explain that the application retains the original event information while recording investigation updates.

Use a prepared test event rather than creating unnecessary alerts on a live network.

### Step 8: Present the forensic timeline and report

- Open the forensic timeline and explain how observations and events are arranged chronologically.
- Return to a prepared event and open its available forensic report.
- Describe how the recorded information can support review and documentation.
- Explain that a report is based on the records available to the application and should not be treated as independent proof of an attack.

### Step 9: Demonstrate cryptographic endpoint identity

If this workflow is configured for the demonstration:

- Open the device identity enrollment page.
- Explain that an administrator creates a time-limited, single-use enrollment invitation.
- Describe how the endpoint generates and retains its private key while the server stores the corresponding public key.
- Show a prepared pending identity and explain that enrollment does not automatically activate it.
- Approve the prepared test identity using the administrator control.
- Explain the PENDING, ACTIVE, SUSPENDED, and REVOKED states.
- Describe challenge-response authentication at a high level: the server issues a short-lived challenge and verifies the endpoint's signed response.
- Explain that used or expired challenges cannot be reused and that revoked identities cannot be reactivated.

Do not reveal invitation tokens, private keys, passwords, or sensitive enrollment data. Do not generate or disclose credentials for the presentation recording.

### Step 10: Present audit records

- Open the device management audit page.
- Show how administrative actions are recorded.
- If suitable demonstration records exist, show the available search or filtering and CSV/PDF export controls.
- Explain why audit records support accountability and forensic review.
- If configured, show the administrator account and invitation management pages, explaining registration, activation, deactivation, and invitation expiry at a high level.
- Explain that supported administrative actions can be linked in the evidence chain and that verification checks record integrity, not the factual truth of an event description.

### Step 11: Conclude with limitations

Summarize the prototype's contribution:

- It discovers devices using locally available network information.
- It records device authorization classifications and security events.
- It provides event investigation, a chronological timeline, and report generation.
- It supports cryptographic endpoint identity enrollment and authentication.
- It records manual and externally scheduled scan runs and presents recent scan history in EAT.
- It supports administrator account and invitation workflows, administrative audit records, and evidence-chain integrity checks for supported actions.
- It includes MAC-address vendor analysis when an IEEE OUI registry is available; vendor information is indicative and not proof of device identity.

State the main limitations clearly:

- Local discovery may not identify every network device.
- Application authorization and archiving do not block Wi-Fi connectivity.
- The Flask development server is intended for local development and demonstration.
- Production use would require additional security hardening and deployment controls.

## 4. Suggested narration

Use the following points to keep the presentation clear:

1. **Problem:** Unknown or unverified devices can create uncertainty for network administrators.
2. **Approach:** The system collects locally available device information and compares it with application authorization records.
3. **Detection:** Devices that are not authorized in the application are flagged for administrator review, not automatically labelled as attackers.
4. **Investigation:** Security events, device records, timelines, reports, and audit entries support structured review.
5. **Identity assurance:** Cryptographic endpoint identity adds a public-key-based authentication workflow beyond MAC-address classification.
6. **Scan history:** Manual and externally scheduled scan runs retain their source, outcome, timestamps, and observed-device count; the dashboard displays recent runs in EAT.
7. **Administration and evidence:** Administrator lifecycle controls and evidence-chain verification support accountability and integrity review.
8. **Limitations:** The prototype monitors and records; it does not enforce wireless network access, and its scheduled scanner requires an external scheduler.

## 5. Demonstration precautions

- Use only networks and devices for which you have permission.
- Prefer prepared demonstration records and isolated test data.
- Do not expose passwords, invitation tokens, private keys, or personal device information.
- Do not modify or delete historical project records during the presentation.
- Avoid claiming that a flagged device is malicious without corroborating evidence.
- If a live scan returns no devices, explain that discovery depends on the host's local network information and continue with prepared records.
- If a feature is unavailable in the demonstration environment, explain the limitation rather than improvising an unverified result.

## 6. Closing statement

The project demonstrates a practical prototype for Wi-Fi device monitoring and forensic analysis. It combines local device discovery, authorization records, security-event investigation, forensic reporting, audit records, and cryptographic endpoint identity. Its purpose is to improve visibility and support structured investigation while making clear the distinction between monitoring and actual network access enforcement.

## 7. After the demonstration

Log out of the application, stop the Flask development server with `Ctrl+C` in the terminal, and keep the project database, reports, audit records, and cryptographic materials protected.
