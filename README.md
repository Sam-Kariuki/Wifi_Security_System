# Wi-Fi Security Monitoring and Forensic Analysis for Unauthorized Device Detection

## Overview

This defensive Wi-Fi/network security monitoring and digital-forensics prototype was developed as a final-year Cybersecurity and Digital Forensics research project. It helps an administrator observe devices reported by the local network, compare them with an authorized-device registry, record potentially unauthorized activity, and investigate security events through a web interface and forensic reports. Use it only on networks you are authorized to monitor.

## Objectives and Features

- Discover devices visible in the local ARP table and compare them with an authorized-device registry.
- Flag unregistered devices for review, record security events, prevent duplicate events, and maintain device-observation history.
- Provide a web dashboard, event-investigation views, and a forensic timeline.
- Record manual and scheduled scan runs, including their source, status, timestamps, device counts, and failure details.
- Display the latest 10 scan runs in the dashboard, with timestamps presented in East Africa Time (EAT).
- Generate forensic reports using ReportLab.
- Support cryptographic endpoint identity, administrator-controlled enrollment, and authentication.
- Support administrator account lifecycle management, invitation-based registration, and administrative audit records.
- Maintain cryptographic evidence-chain records for supported administrative actions and provide chain verification.
- Provide MAC-address vendor analysis using an available IEEE OUI registry.

Unknown devices are treated as potentially unauthorized, not automatically malicious.

### Endpoint identity and enrollment

- Uses Ed25519 public-key cryptography for endpoint identity and challenge-response authentication.
- Uses administrator-issued, expiring, single-use enrollment invitations.
- Newly enrolled endpoints remain `PENDING` until approved by an administrator.
- Supports `PENDING`, `ACTIVE`, `SUSPENDED`, and `REVOKED` states.
- Uses short-lived, single-use authentication challenges to reduce replay risk and records relevant activity in audit records.

MAC, IP, and hostname values are supporting network metadata, not cryptographic proof of endpoint identity.

## Technology Stack
Python, Flask, SQLite, Cryptography (Ed25519), ReportLab, HTML/CSS/JavaScript, and Wireshark for supporting network analysis.

## Project Structure

```text
Wifi_Security_System/
|-- app.py
|-- database/          # Database functionality
|-- detection/         # Device authorization and detection
|-- endpoint_agent/    # Endpoint client, keys, and provisioning
|-- monitor/           # Device discovery, MAC analysis, and scheduled scanning
|-- reports/           # Forensic report generation
|-- security/          # Identity, administration, evidence chain, time, and event logging
|-- templates/         # Dashboard, device, investigation, and administrator interfaces
|-- requirements.txt
`-- README.md
```

The local SQLite database, endpoint private keys, secrets, backups, logs, and generated reports are sensitive/runtime files and should not be committed to the remote repository.

### Scan history and scheduling

Scan runs are stored in the SQLite `scan_runs` table. Manual scans initiated through the web application and scheduled scans record their source, start and finish times, outcome, and device count where applicable. Failed runs retain an error summary. The dashboard displays the 10 most recent runs. UTC timestamps are stored consistently and formatted for the interface in Africa/Nairobi time (EAT).

`monitor/scheduled_scan.py` is a one-shot entry point intended for an external scheduler. It is not itself a continuously running scheduler; recurring execution must be configured separately by an authorized operator. Its operational log is written to `logs/scheduled_scan.log`.

### Administration and evidence integrity

Administrator management supports invitation-based registration and account activation/deactivation workflows. Administrative actions are recorded for accountability. The evidence-chain module provides cryptographic linking and verification for supported records. Chain verification supports integrity review; it does not independently prove that the original event description is factually correct.

## Requirements and Installation

Requirements: Python 3, pip, access to the local ARP table, and authorization to monitor the test network. Dependencies are listed in `requirements.txt`.

From the project root:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

On Windows PowerShell, activate the environment with:

```powershell
.venv\Scripts\Activate.ps1
```

## Running the Application

Start the application from the project root:

```bash
python app.py
```

Open `http://127.0.0.1:5000` for local development. Stop the server with `Ctrl+C`. The built-in Flask development server and debug mode are for local development and controlled testing only; do not expose them to untrusted networks.

## Security and Privacy

- Monitor only networks and devices for which you have explicit authorization.
- Protect administrator credentials, endpoint private keys, and local secrets. Never commit or share them.
- Verify unknown-device observations before treating them as security incidents.
- Use HTTPS with a trusted certificate beyond local development.
- Production deployment requires further hardening, including secure server configuration, access controls, rate limiting, secret management, and monitoring.

## Testing and Validation

Controlled testing has covered Python compilation and dependency checks; endpoint enrollment, approval, and invitation validation; HTTPS transport and certificate validation; challenge-response authentication and replay rejection; endpoint suspension, reactivation, and revocation; and audit-record and SQLite integrity checks.

Detailed test evidence should be maintained in a separate testing report. Tests using temporary databases, keys, or certificates should not modify live project records.

## Limitations

- Discovery relies on information available in the local ARP table and may not reveal every network device.
- Results depend on the host operating system, network configuration, and current network activity.
- MAC, IP, and hostname information can change or be unreliable. (- **NB:Network identifier reliability:** MAC addresses, IP addresses, and hostnames may change, be randomized, duplicated, or become unavailable. Although the system reduces dependence on these identifiers through stable cryptographic endpoint identities and challenge-response authentication, initial network discovery and device correlation may still be affected by changes in network metadata.)
- This is a research prototype, not a complete enterprise wireless intrusion detection or prevention platform.
- Production use requires further security hardening and deployment testing.

## Research Context

**Project:** Final-year Cybersecurity and Digital Forensics research project.

**Title:** Wi-Fi Security Monitoring and Forensic Analysis for Unauthorized Device Detection.
