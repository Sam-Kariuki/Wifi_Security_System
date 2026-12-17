# Wi-Fi Security Monitoring and Forensic Analysis System

## 1. Project Overview

The Wi-Fi Security Monitoring and Forensic Analysis System is a lightweight security monitoring prototype developed for a controlled senior-school network environment.

It helps administrators discover network devices, identify potentially unauthorized devices, investigate security events and maintain verifiable records for forensic review.

The system is developed using Python, Flask, SQLite, HTML, CSS and JavaScript, with Ed25519 cryptography for enrolled endpoint authentication.

## 2. Main Features

- **Network Monitoring:** Discovers network devices visible to the monitoring host.

- **Device Management:** Maintains a registry of authorized devices.

- **Security Events:** Identifies unregistered devices for administrator investigation.

- **Endpoint Authentication:** Uses Ed25519 cryptographic identity verification.

- **Administrator Management:** Supports administrator accounts and invitations.

- **Scheduled Scanning:** Supports configurable recurring network scans.

- **Scan History:** Records manual and scheduled scan activity.

- **Evidence Integrity:** Uses SHA-256 verification for supported evidence records.

- **Forensic Reporting:** Generates PDF reports for investigation and review.

## 3. Supported Environments

The project includes:

- Kali Linux support for the main application and validated monitoring environment.

- Windows endpoint support for device provisioning, enrollment and authentication.

- Windows Task Scheduler integration for recurring scans, with runtime validation still outstanding.

Refer to the Testing Report for the current validation status and platform limitations.

## 4. Requirements

- Python 3.

- Git.

- Kali Linux or Windows.

- A network environment accessible to the monitoring host.

- A modern web browser.

Refer to `INSTALLATION_GUIDE.md` for installation instructions.

## 5. Documentation

| **Document** | **Purpose** |
| :-: | :-: |
| `INSTALLATION_GUIDE.md` | Installing and starting the application. |
| `USER_GUIDE.md` | Operating the system through the graphical interface. |
| `WINDOWS_ENDPOINT_ENROLLMENT_GUIDE.md` | Preparing and enrolling Windows endpoints. |
| `DEMONSTRATION_GUIDE.md` | Demonstrating the main system functions. |
| `TESTING_REPORT.md` | Testing evidence, results and limitations. |

## 6. Important Scope and Limitations

The system is a monitoring and forensic analysis prototype, not a complete enterprise Wireless Intrusion Detection and Prevention System.

It does not automatically block unauthorized devices. An unregistered device is classified as *Potentially Unauthorized* and requires administrator review.

Discovery depends on network visibility, and identity-correlation indicators do not independently prove MAC spoofing.

## 7. Project Purpose

The project demonstrates how lightweight network monitoring, cryptographic endpoint authentication and evidence-integrity mechanisms can support security investigations in a senior-school network environment.

