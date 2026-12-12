# Wi-Fi Security Monitoring and Forensic Analysis for Unauthorized Device Detection

## Overview

This defensive Wi-Fi and network security monitoring and digital-forensics prototype was developed as a final-year Cybersecurity and Digital Forensics research project.

The system helps an administrator observe devices reported by the local network, compare them with an authorized-device registry, identify potentially unauthorized devices, record security events, and investigate observations through a web interface and forensic reports.

It also provides cryptographic endpoint identity management using Ed25519 public-key cryptography. This allows registered endpoints to authenticate independently of changing network identifiers such as MAC addresses and IP addresses.

The system is intended for authorized networks and controlled research environments. Unknown devices are treated as potentially unauthorized and require investigation; they are not automatically classified as malicious.

## Objectives and Features

The project provides the following capabilities:

- Discover devices visible through locally available network information, including the ARP table.

- Compare discovered devices with an authorized-device registry.

- Flag unregistered devices for administrator review.

- Record security events and prevent duplicate event creation for repeated observations.

- Maintain device-observation history and a forensic timeline.

- Provide a Flask-based web dashboard and investigation interface.

- Record manual and scheduled scan runs, including their source, status, timestamps, device counts and failure details.

- Display the latest 10 scan runs in the dashboard.

- Store timestamps in UTC and display them in East Africa Time (EAT).

- Generate forensic PDF reports using ReportLab.

- Analyse MAC addresses using an available IEEE OUI registry to provide indicative manufacturer information.

- Support cryptographic endpoint identity enrollment and challenge-response authentication.

- Support administrator-controlled endpoint approval and identity lifecycle management.

- Support administrator invitation-based registration and numeric enrollment codes.

- Maintain administrator authentication and activity audit records.

- Maintain cryptographic evidence-chain records for supported actions and provide integrity verification.

- Support Linux and Windows endpoint key-management implementations.

## Endpoint Identity and Enrollment

The endpoint identity subsystem uses Ed25519 public-key cryptography.

Its capabilities include:

- Administrator-issued, expiring, single-use enrollment invitations.

- Eight-digit numeric enrollment codes with expiry and validation controls.

- Enrollment requests that create identities in the PENDING state.

- Administrator approval before an endpoint becomes ACTIVE.

- PENDING, ACTIVE, SUSPENDED and REVOKED identity states.

- Short-lived, single-use authentication challenges.

- Signature verification using the registered public key.

- Rejection of invalid signatures, expired challenges, consumed challenges and inactive identities.

- Audit records for relevant identity-management and authentication activity.

- Platform-specific endpoint key management for Linux and Windows.

An endpoint's private key remains on that endpoint. The server stores the corresponding public identity information.

MAC addresses, IP addresses and hostnames are supporting network metadata. They are not cryptographic proof of endpoint identity.

## Technology Stack

- Python

- Flask

- SQLite

- Ed25519 public-key cryptography

- ReportLab

- HTML, CSS and JavaScript

- Linux systemd for recurring scheduled scans

- Wireshark for supporting network analysis

## Project Structure

```
Wifi_Security_System/

├── app.py

├── database/          # Database functionality

├── detection/         # Device authorization and detection

├── endpoint_agent/    # Endpoint client, keys and provisioning

├── monitor/           # Device discovery, MAC analysis and scheduled scanning

├── reports/           # Forensic report generation

├── security/          # Identity, administration, evidence chain,

│                      # time handling and event logging

├── templates/         # Dashboard and application interfaces

├── requirements.txt

└── README.md
```

The local SQLite database, endpoint private keys, application secrets, backups, logs and generated reports are sensitive runtime files. They should be protected and excluded from source control.

## Scan History and Scheduling

Scan runs are recorded in the SQLite `scan_runs` table.

Manual scans initiated through the web application and scheduled scans record their source, start and finish times, outcome and device count where applicable. Failed runs retain an error summary.

The dashboard displays the 10 most recent scan runs. UTC timestamps are stored consistently and formatted for the interface in Africa/Nairobi time (EAT).

The scanner is implemented in `monitor/scheduled_scan.py` as a one-shot execution module. Recurring execution is provided separately by a systemd user service and timer.

In the validated Kali Linux MAIN deployment:

- The systemd service executes the scheduled scanner.

- The timer triggers an initial run approximately one minute after activation.

- Subsequent executions are scheduled approximately every 15 minutes.

- Two consecutive automatic executions completed successfully.

- The automatic scan runs were recorded in the MAIN SQLite database.

- The scheduler operates independently of the Flask web application.

The scheduler's operational messages can be reviewed through the systemd journal. The scanner also writes to `logs/scheduled_scan.log`.

Useful monitoring commands:

```
systemctl --user status wifi-security-main-scan.timer --no-pager -l


systemctl --user list-timers --all | grep wifi-security-main-scan


journalctl --user -u wifi-security-main-scan.service -n 30 --no-pager
```

This feature provides periodic network discovery. It is not continuous packet-level monitoring. Scheduled execution depends on the systemd user manager being active, the host being awake and the network being available.

## Administration and Evidence Integrity

Administrator management supports invitation-based registration and account lifecycle operations, including supported activation and deactivation workflows.

Administrative and security-related actions are recorded in audit records.

The evidence-chain module uses cryptographic hashing to link supported records and provide integrity verification. It supports the detection of changes to records covered by the chain.

Evidence-chain verification supports forensic integrity review. It does not independently prove that an original observation or event description is factually correct, nor does it constitute a complete legal chain-of-custody process.

## Requirements and Installation

Requirements:

- Python 3

- pip

- Access to locally available network discovery information

- Authorization to monitor the target network

Python dependencies are listed in `requirements.txt`.

From the project root, create and activate a virtual environment:

```
python3 -m venv .venv

source .venv/bin/activate

python -m pip install -r requirements.txt
```

On Windows PowerShell, activate the virtual environment with:

```
.venv\Scripts\Activate.ps1
```

The endpoint agent includes platform-specific key-management implementations. Use the appropriate endpoint environment and instructions when provisioning or running the endpoint client.

## Running the Application

Start the Flask application from the project root:

```
python app.py
```

Open the following address in a browser for local development:

```
http://127.0.0.1:5000
```

Stop the application with `Ctrl+C`.

The built-in Flask development server is intended for local development and controlled testing. Do not expose it to untrusted networks or treat it as a production deployment.

## Security and Privacy

- Monitor only networks and devices for which you have explicit authorization.

- Protect administrator credentials, endpoint private keys and local application secrets.

- Never commit or share private keys, passwords, enrollment tokens or active credentials.

- Verify unfamiliar device observations before treating them as security incidents.

- Use HTTPS with a trusted certificate beyond local development.

- Keep exported forensic reports and audit records protected.

- Use isolated test databases and test identities for demonstrations where possible.

- Apply additional access-control and deployment hardening before production use.

## Testing and Validation

Testing has covered:

- Python compilation and dependency validation.

- Database integrity and foreign-key checks.

- Scan-history migration and recording.

- Manual and scheduled scan-run success and failure handling.

- Live network discovery and recurring systemd scheduled scanning.

- MAC vendor analysis.

- Endpoint enrollment using administrator invitations and numeric enrollment codes.

- Endpoint approval and identity lifecycle operations.

- HTTPS transport and certificate validation.

- Ed25519 challenge-response authentication.

- Authentication challenge replay rejection.

- Rejection of invalid credentials and inactive endpoint identities.

- Linux and Windows endpoint integration.

- Administrator account lifecycle operations.

- Audit-record and evidence-chain integrity checks.

- UTC timestamp storage and EAT presentation.

- Forensic PDF timestamp and evidence-hash validation.

Detailed test evidence is maintained in `TESTING_REPORT.md`.

Tests using temporary databases, keys or certificates should remain isolated from live project records.

## Limitations

- Discovery relies on information available to the host, including its local ARP table, and may not reveal every device on a network.

- Results depend on the host operating system, network configuration and current network activity.

- MAC addresses, IP addresses and hostnames may change, be randomized, duplicated or become unavailable.

- MAC vendor identification depends on available OUI data and may be unavailable or uncertain for locally administered or randomized addresses.

- Cryptographic endpoint identity reduces dependence on network identifiers for authentication, but initial network discovery and device correlation can still be affected by changing network metadata.

- Scheduled scanning provides periodic discovery rather than continuous packet-level monitoring.

- Scheduled execution depends on the host, systemd user manager, network availability and timer configuration.

- Application-level authorization and device classification do not block a device from connecting to Wi-Fi or transmitting network traffic.

- The system is a research prototype, not a complete enterprise wireless intrusion detection, prevention or network access-control platform.

- Production use requires further security hardening, deployment testing, access-control review, secure secret management and operational monitoring.

## Research Context

**Project:** Final-year Cybersecurity and Digital Forensics research project.

**Title:** Wi-Fi Security Monitoring and Forensic Analysis for Unauthorized Device Detection.
