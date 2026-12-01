# Testing and Validation Report

## Project Information

**Project Title:** Wi-Fi Security Monitoring and Forensic Analysis for Unauthorized Device Detection

**Project Area:** Cybersecurity and Digital Forensics

**Test Date:** 1 December 2026

**Test Environment:** Kali Linux, Python 3.14.8, and a dedicated Python virtual environment.

## 1. Introduction

This report documents the testing and validation activities conducted on the Wi-Fi Security Monitoring and Forensic Analysis system.

The testing focused on application integrity, endpoint enrollment, cryptographic authentication, HTTPS communication, replay protection, endpoint identity lifecycle management, audit records, and database integrity.

Testing was conducted in a controlled environment using temporary databases, endpoint keys, and certificates where applicable. The live project database was preserved.

## 2. Test Environment

The development and testing environment included:

- Operating System: Kali Linux.
- Programming Language: Python 3.14.8.
- Web Framework: Flask.
- Database: SQLite.
- Cryptography: Ed25519 public-key cryptography.
- Reporting: ReportLab.
- Network Analysis: Wireshark.
- Virtual Environment: `.venv-kali`.

Dependencies were checked using pip, and the application modules were checked for Python compilation errors.

## 3. Testing Approach

The system was evaluated through controlled functional, integration, security, and integrity tests.

Temporary databases and cryptographic materials were used for isolated tests to avoid modifying live project records.

The tests examined whether the application correctly handled valid and invalid enrollment requests, administrator approval, authentication challenges, replay attempts, endpoint status changes, and database consistency.

## 4. Test Cases and Results

| No. | Test Area | Expected Result | Actual Result | Status |
|---|---|---|---|---|
| 1 | Python compilation | Project modules compile successfully | Compilation completed successfully | PASS |
| 2 | Dependency validation | Required dependencies are available | Imports succeeded and pip check reported no broken requirements | PASS |
| 3 | HTTPS transport | Trusted certificates are accepted and invalid certificates rejected | Trusted certificate accepted; untrusted and hostname-mismatched certificates rejected | PASS |
| 4 | Endpoint enrollment | Valid invitation permits enrollment | Endpoint enrolled successfully and entered PENDING status | PASS |
| 5 | Invitation security | Invalid, expired, and consumed invitations are rejected | All tested invalid invitation scenarios were rejected | PASS |
| 6 | Administrator approval | Authorized administrator can approve an enrolled endpoint | Endpoint approval succeeded | PASS |
| 7 | Challenge-response authentication | Valid endpoint identity can authenticate | Authentication succeeded over HTTPS | PASS |
| 8 | Replay protection | Reused authentication request is rejected | Replayed request rejected with HTTP 401 | PASS |
| 9 | Endpoint lifecycle | Suspension, reactivation, and revocation are enforced | All tested status transitions behaved as expected | PASS |
| 10 | Audit and database integrity | Security activity is recorded and database remains consistent | Audit records, SQLite integrity, and foreign-key checks passed | PASS |
| 11 | Scan-run schema migration | Scan history schema can be created or upgraded safely and repeatedly | Controlled migration and repeatability checks completed; SQLite integrity remained valid | PASS |
| 12 | Manual scan-run lifecycle | Authenticated, CSRF-protected manual scans record success and failure outcomes | Route checks rejected unauthenticated and missing-CSRF requests; mocked success (including zero devices) and failure paths recorded the expected outcomes | PASS |
| 13 | Scheduled scan-run lifecycle | One-shot scheduled scan records its source, outcome, count, and failure details | Controlled mocked success and failure checks confirmed scan-run finalization and logging | PASS |
| 14 | Dashboard scan history | Recent scan runs are presented with source, status, EAT timestamps, counts, and failure summaries | Dashboard rendering and empty-history state were checked; table column headings appear when scan records are present | PASS |

## 5. Detailed Security Test Results

### 5.1 HTTPS Transport Validation

The HTTPS transport test verified:

- Generation of a temporary localhost TLS certificate.
- Acceptance of a trusted certificate.
- Successful HTTPS JSON communication.
- Rejection of an untrusted certificate.
- Rejection of a hostname mismatch.
- Rejection of a plain HTTP URL.

**Result: PASS**

Temporary certificates and private server keys were discarded after testing.

### 5.2 HTTPS End-to-End Integration

The integration test evaluated the complete endpoint authentication workflow.

The test verified:

- Availability of an active test administrator.
- Successful local HTTPS application startup.
- Temporary endpoint key-pair generation.
- Endpoint enrollment through HTTPS.
- Administrator approval of the endpoint.
- Successful endpoint authentication.
- Rejection of a replayed authentication request.
- Consumption of the authentication challenge.
- Creation of exactly one successful connection record.
- Verification of identity audit records.
- Successful SQLite and foreign-key integrity checks.

**Result: PASS**

The replay attempt was rejected with HTTP 401. No temporary database, endpoint keys, or certificates were retained. The live database was not modified.

### 5.3 Endpoint Identity Lifecycle and Revocation

The lifecycle test examined endpoint identity management.

The test verified:

- Endpoint enrollment and activation.
- Successful suspension of an active endpoint.
- Rejection of previously issued challenges after suspension.
- Prevention of new challenges for suspended endpoints.
- Successful reactivation.
- Successful authentication after reactivation.
- Successful endpoint revocation.
- Rejection of previously issued challenges after revocation.
- Prevention of new challenges for revoked endpoints.
- Prevention of reactivation after revocation.
- Recording of status changes in audit records.
- Database integrity.

**Result: PASS**

The final test identity remained REVOKED, as expected. The temporary database and endpoint keys were discarded.

### 5.4 Enrollment Security

The enrollment security test verified:

- Rejection of invalid invitation tokens.
- Successful enrollment using a valid invitation.
- Rejection of previously consumed invitations.
- Rejection of expired invitations.
- Prevention of invitation creation by inactive administrators.
- Rejection of invitations created by administrators who later became inactive.
- Verification of invitation records.
- Database and foreign-key integrity.

**Result: PASS**

Only the valid test endpoint was enrolled.

### 5.5 Administrator Account Lifecycle Security

Administrator account management was tested using isolated temporary databases.

The tests verified:

- Deactivation of an administrator account.
- Reactivation of an inactive administrator account.
- Rejection of duplicate reactivation requests.
- Prevention of self-reactivation.
- Preservation of the expected account statuses.
- Creation of authentication audit records for account lifecycle actions.
- Inclusion of the corresponding audit records in the evidence chain.
- Successful verification of evidence-chain integrity.

The Flask route tests additionally verified:

- Unauthenticated requests are redirected to login.
- Invalid CSRF tokens are rejected.
- A valid reactivation request is accepted.
- The target account becomes active.
- A successful reactivation audit record is created.
- Duplicate requests do not create additional audit records.

The administrator accounts page was also rendered using a temporary database. The test confirmed the correct reactivation route, POST method, CSRF field, button visibility, prevention of self-reactivation controls, and EAT-formatted account creation time.

**Result: PASS**

All tests used synthetic administrator records and temporary databases. The live administrator database was not modified.

### 5.6 Timestamp and Forensic Report Validation

Timestamp handling was tested to ensure consistent UTC storage and East Africa Time (EAT) presentation.

The tests verified:

- Conversion of UTC timestamps to Africa/Nairobi time.
- Correct handling of timezone-aware timestamps.
- Consistent interpretation of legacy naive timestamps as EAT.
- Rejection of naive values by the UTC timestamp-generation utility.
- Use of the centralized EAT formatting filter in application templates.
- EAT timestamp presentation in individual forensic PDF reports.
- EAT timestamp presentation in device-management audit PDF reports.
- Preservation of original UTC records when calculating the audit evidence hash.

Synthetic timestamps were used to verify the displayed values. The audit PDF test confirmed that the displayed timestamp was converted to EAT while the evidence hash continued to match the original UTC record.

**Result: PASS**

The tests did not require modification of existing database evidence records.

## 6. Overall Results

All recorded validation tests completed successfully.

| Test Category | Result |
|---|---|
| Application compilation | PASS |
| Dependency validation | PASS |
| HTTPS transport | PASS |
| HTTPS integration | PASS |
| Endpoint enrollment | PASS |
| Invitation security | PASS |
| Challenge-response authentication | PASS |
| Replay protection | PASS |
| Identity lifecycle management | PASS |
| Audit and database integrity | PASS |
| Administrator account lifecycle | PASS |
| Administrator route and CSRF validation | PASS |
| Administrator page rendering | PASS |
| Evidence-chain verification for administrator actions | PASS |
| UTC-to-EAT timestamp conversion | PASS |
| Forensic PDF timestamp validation | PASS |
| Audit PDF timestamp and evidence-hash validation | PASS |
| Scan-run migration and schema validation | PASS |
| Manual scan-run success, zero-device, and failure handling | PASS |
| Scheduled scan-run controlled success and failure handling | PASS |
| Dashboard scan-history and empty-state rendering | PASS |

## 7. Limitations

The system has the following limitations:

1. Network device discovery relies on information available through the local ARP table and may not identify every device on a network.
2. Discovery results depend on operating system, network configuration, and current network activity.
3. MAC addresses, IP addresses, and hostnames are supporting metadata and do not independently prove endpoint identity.
4. The project is a research prototype and is not a complete enterprise wireless intrusion detection and prevention platform.
5. Production deployment requires additional security hardening, including HTTPS configuration, access controls, rate limiting, secure secret management, and operational monitoring.
6. Successful controlled testing does not establish that the application is ready for unrestricted production deployment.

## 8. Conclusion

The testing activities demonstrate that the implemented system performs its principal endpoint identity management and security monitoring functions under the tested conditions.

The HTTPS, enrollment, authentication, replay protection, identity lifecycle, audit logging, database integrity, and controlled scan-history lifecycle tests produced the expected results. Manual and scheduled scan-run outcomes were checked using controlled test paths; this does not represent a live network scan or an activated recurring scheduler.

The project therefore meets the tested functional and security objectives of the research prototype. Further testing in additional network environments and production-level security hardening would be necessary before operational deployment.

---

**End of Report**
