# Testing and Validation Report

## Project Information

**Project Title:** Wi-Fi Security Monitoring and Forensic Analysis for Unauthorized Device Detection

**Project Area:** Cybersecurity and Digital Forensics

**Test Date:** 12 December 2026

**Test Environment:** Kali Linux, Python 3.14.8, dedicated Python virtual environments and a Windows endpoint test environment.


## 1. Introduction

This report documents the testing and validation activities conducted on the Wi-Fi Security Monitoring and Forensic Analysis system.

The testing focused on application integrity, network device discovery, scan-history management, recurring scheduled scanning, endpoint enrollment, cryptographic authentication, HTTPS communication, replay protection, endpoint identity lifecycle management, administrator account management, audit records and database integrity.

Testing was conducted in controlled environments. Temporary databases, endpoint keys and certificates were used for isolated tests where applicable. A separate test copy was used for development and validation activities requiring database isolation.

The MAIN project database was preserved during the isolated tests. The recurring scheduler was subsequently configured and tested in the MAIN Kali Linux deployment.

## 2. Test Environment

The development and testing environments included:

- Operating System: Kali Linux.

- Additional endpoint environment: Windows.

- Programming Language: Python 3.14.8 on Kali Linux.

- Web Framework: Flask.

- Database: SQLite.

- Cryptography: Ed25519 public-key cryptography.

- Reporting: ReportLab.

- Network Analysis: Wireshark.

- Kali virtual environments: `.venv-kali` and `.venv-test`.

- Scheduling: systemd user service and timer.

- Endpoint communication: HTTPS.

Dependencies were checked using pip, and application modules were checked for Python compilation errors.

## 3. Testing Approach

The system was evaluated through controlled functional, integration, security and integrity tests.

The testing approach included:

1. Python compilation and dependency validation.

2. Database migration and integrity verification.

3. Controlled application and route testing.

4. Endpoint enrollment and administrator approval.

5. HTTPS transport and certificate validation.

6. Ed25519 challenge-response authentication.

7. Authentication replay and invalid-request testing.

8. Endpoint suspension, reactivation and revocation.

9. Administrator account lifecycle testing.

10. Audit-record and evidence-chain verification.

11. Timestamp and forensic-report validation.

12. Live network discovery and recurring scheduler validation.

Temporary databases and cryptographic materials were used for isolated tests to avoid modifying live project records.

Live scheduler tests were conducted on the MAIN deployment after verifying its database configuration.

## 4. Test Cases and Results

| **No.** | **Test Area** | **Expected Result** | **Actual Result** | **Status** |
| :-: | :-: | :-: | :-: | :-: |
| 1 | Python compilation | Project modules compile successfully | Compilation completed successfully | PASS |
| 2 | Dependency validation | Required dependencies are available | Imports succeeded and `pip check` reported no broken requirements | PASS |
| 3 | HTTPS transport | Trusted certificates are accepted and invalid certificates rejected | Trusted certificate accepted; untrusted and hostname-mismatched certificates rejected | PASS |
| 4 | Endpoint enrollment | Valid invitation permits enrollment | Endpoint enrolled successfully and entered PENDING status | PASS |
| 5 | Invitation security | Invalid, expired and consumed invitations are rejected | All tested invalid invitation scenarios were rejected | PASS |
| 6 | Administrator approval | Authorized administrator can approve an enrolled endpoint | Endpoint approval succeeded | PASS |
| 7 | Challenge-response authentication | Valid endpoint identity can authenticate | Authentication succeeded over HTTPS | PASS |
| 8 | Replay protection | Reused authentication request is rejected | Replayed request rejected with HTTP 401 | PASS |
| 9 | Endpoint lifecycle | Suspension, reactivation and revocation are enforced | All tested identity status transitions behaved as expected | PASS |
| 10 | Audit and database integrity | Security activity is recorded and database remains consistent | Audit records, SQLite integrity and foreign-key checks passed | PASS |
| 11 | Scan-run schema migration | Scan-history schema can be created or upgraded safely and repeatedly | Controlled migration and repeatability checks completed; SQLite integrity remained valid | PASS |
| 12 | Manual scan-run lifecycle | Authenticated, CSRF-protected manual scans record success and failure outcomes | Route checks rejected unauthenticated and missing-CSRF requests; mocked success, zero-device and failure paths recorded expected outcomes | PASS |
| 13 | Scheduled scan-run lifecycle | One-shot scheduled scan records its source, outcome, count and failure details | Controlled mocked success and failure checks confirmed scan-run finalization and logging | PASS |
| 14 | Dashboard scan history | Recent scan runs display source, status, EAT timestamps, counts and failure summaries | Dashboard rendering and empty-history state were checked | PASS |
| 15 | Live recurring scheduler | Enabled systemd timer executes scheduled scans and records successful runs in the MAIN database | Two consecutive automatic executions completed successfully and were recorded in scan history | PASS |

## 5. Detailed Security and Integration Test Results

### 5.1 HTTPS Transport Validation

The HTTPS transport test verified:

- Generation of a temporary TLS certificate.

- Acceptance of a trusted certificate.

- Successful HTTPS JSON communication.

- Rejection of an untrusted certificate.

- Rejection of a hostname mismatch.

- Rejection of a plain HTTP URL where HTTPS was required.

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

- Creation of the expected successful authentication record.

- Verification of identity audit records.

- Successful SQLite and foreign-key integrity checks.

**Result: PASS**

The replay attempt was rejected with HTTP 401. Temporary databases, endpoint keys and certificates were not retained. The live database was not modified by this isolated integration test.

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

The enrollment security test initially evaluated administrator-issued invitations.

The tests verified:

- Rejection of invalid invitation tokens.

- Successful enrollment using a valid invitation.

- Rejection of previously consumed invitations.

- Rejection of expired invitations.

- Prevention of invitation creation by inactive administrators.

- Rejection of invitations created by administrators who later became inactive.

- Verification of invitation records.

- Database and foreign-key integrity.

**Result: PASS**

Only the valid test endpoint was enrolled during the isolated invitation test.

The project was subsequently extended to support eight-digit numeric enrollment codes. The numeric-code implementation was tested separately.

The numeric-code tests verified:

- Generation of an eight-digit code.

- Hash-only storage rather than plaintext code storage.

- Successful enrollment using a valid code.

- Creation of a PENDING endpoint identity.

- Consumption of the code after successful enrollment.

- Rejection of a reused or consumed code.

- Rejection of expired codes.

- Rejection of invalid codes.

- Activation of source-based rate limiting after repeated failed attempts.

- Rejection of further attempts from a locked source.

- Preservation of an unconsumed valid code when an attempt is rejected due to the source lock.

- Continued availability of the original invitation-based enrollment method.

**Numeric enrollment result: PASS**

### 5.5 Administrator Account Lifecycle Security

Administrator account management was tested using isolated temporary databases.

The tests verified:

- Deactivation of an administrator account.

- Reactivation of an inactive administrator account.

- Rejection of duplicate reactivation requests.

- Prevention of self-reactivation.

- Preservation of expected account statuses.

- Creation of authentication audit records for account lifecycle actions.

- Inclusion of corresponding audit records in the evidence chain.

- Successful verification of evidence-chain integrity.

The Flask route tests additionally verified:

- Unauthenticated requests are redirected to login.

- Invalid CSRF tokens are rejected.

- A valid reactivation request is accepted.

- The target account becomes active.

- A successful reactivation audit record is created.

- Duplicate requests do not create additional audit records.

The administrator accounts page was also rendered using a temporary database. The test confirmed the expected reactivation route, POST method, CSRF field, button visibility, prevention of self-reactivation controls and EAT-formatted account creation time.

**Result: PASS for the tested account lifecycle and route scenarios.**

The testing did not establish a complete role-based administrator hierarchy. The current prototype does not implement differentiated administrator roles, and permissions for managing other administrator accounts require further review.

### 5.6 Timestamp and Forensic Report Validation

Timestamp handling was tested to ensure consistent UTC storage and East Africa Time presentation.

The tests verified:

- Conversion of UTC timestamps to Africa/Nairobi time.

- Correct handling of timezone-aware timestamps.

- Consistent interpretation of legacy naive timestamps as EAT.

- Rejection of naive values by the UTC timestamp-generation utility.

- Use of the centralized EAT formatting filter in application templates.

- EAT timestamp presentation in individual forensic PDF reports.

- EAT timestamp presentation in device-management audit PDF reports.

- Preservation of original UTC records when calculating the audit evidence hash.

Synthetic timestamps were used to verify displayed values.

The audit PDF test confirmed that the displayed timestamp was converted to EAT while the evidence hash continued to match the original UTC record.

**Result: PASS**

The tests did not require modification of existing database evidence records.

### 5.7 Windows Endpoint Integration

The Windows endpoint integration test evaluated the endpoint agent on a Windows environment communicating with the Kali Linux server over HTTPS.

The test verified:

- HTTPS connectivity to the Kali Linux application.

- Acceptance of the server certificate using the supplied public CA certificate.

- Successful Windows endpoint key-store initialization.

- Local generation and storage of Ed25519 endpoint keys.

- Numeric-code enrollment over HTTPS.

- Creation of a PENDING endpoint identity.

- Administrator approval of the enrolled identity.

- Successful endpoint authentication using the registered private key.

- Verification of the endpoint identity fingerprint and authentication record.

The Windows endpoint successfully authenticated with the server after approval.

The Windows negative authentication tests verified:

- Rejection of an incorrect private-key passphrase.

- Rejection of an unknown endpoint identity.

- Rejection of a suspended endpoint identity.

- Acceptance of an original valid authentication challenge.

- Rejection of a consumed authentication challenge when replayed.

**Negative authentication test result: PASS**

Five reported authentication scenarios completed with no failures.

The endpoint agent includes platform-specific key-management implementations for Linux and Windows. Windows runtime validation was conducted in the Windows test environment rather than by directly importing Windows-only modules on Kali Linux.

### 5.8 Evidence-Chain Integrity

The evidence-chain mechanism was tested to assess the integrity of supported records.

The tests verified:

- Creation of cryptographically linked evidence records.

- Inclusion of supported administrative and security actions.

- Successful verification of an untampered chain.

- Detection of changes to supported chained records.

- Detection of integrity inconsistencies during verification.

- Database integrity following the controlled tests.

**Result: PASS for the tested evidence-chain integrity scenarios.**

The evidence chain supports integrity checking of records covered by the implementation. It does not prove the factual accuracy of original observations, prevent every possible database-level compromise or replace formal forensic evidence-handling procedures.

### 5.9 Live Network Discovery

The live network discovery test was conducted in the authorized Kali Linux test environment.

The scanner used the discovery information available to the host and recorded the observed devices in the MAIN project's scan history.

The test confirmed that:

- The scheduled scanner could execute against the MAIN database.

- Device observations were returned.

- Authorized-device comparisons were performed.

- Manufacturer information was displayed where available.

- Unregistered observations were classified for review.

- Repeated observations did not create duplicate security events where an existing matching event was already present.

Two devices were observed during the documented MAIN scheduled executions. The result demonstrates operation under the tested network conditions; it does not establish that every device on the network can always be discovered.

**Result: PASS under the tested network conditions.**

### 5.10 Live Recurring systemd Scheduler

The recurring scheduler was configured in the Kali Linux MAIN deployment using a systemd user service and timer.

The service executes:

`monitor.scheduled_scan`

The timer was configured to initiate its first execution approximately one minute after activation and to schedule subsequent executions approximately every 15 minutes.

The service was manually validated before the timer was enabled. The timer was then enabled and verified as active.

Two consecutive automatic executions were observed.

| **Execution** | **Observed completion time (EAT)** | **Scan record ID** | **Source** | **Status** | **Devices observed** |
| :-: | :-: | :-: | :-: | :-: | :-: |
| First automatic execution | 12 December 2026, 14:55:40 | 2 | scheduled | success | 2 |
| Second automatic execution | 12 December 2026, 15:11:00 | 3 | scheduled | success | 2 |

The database records confirmed:

- Both executions were recorded in the MAIN SQLite database.

- Both runs used the `scheduled` source.

- Both runs completed with `success` status.

- Both runs recorded two observed devices.

- Start and finish timestamps were stored in UTC.

- The dashboard presents timestamps in EAT.

- The systemd service completed successfully.

- The timer remained enabled and active after the executions.

- The subsequent timer trigger was displayed by systemd.

The initial manual service validation also completed successfully and created a separate scheduled scan record.

Repeated observations of the same unregistered device did not create duplicate security events during the automatic runs.

**Result: PASS**

This test establishes successful recurring execution during the observed test period. It does not establish uninterrupted operation under every host, network or power condition.

## 6. Overall Results

The documented controlled and live validation activities produced the expected results for the tested scenarios.

| **Test Category** | **Result** |
| :-: | :-: |
| Application compilation | PASS |
| Dependency validation | PASS |
| HTTPS transport | PASS |
| HTTPS integration | PASS |
| Invitation-based endpoint enrollment | PASS |
| Numeric-code endpoint enrollment | PASS |
| Enrollment validation and rate limiting | PASS |
| Administrator approval | PASS |
| Ed25519 challenge-response authentication | PASS |
| Authentication replay protection | PASS |
| Endpoint identity lifecycle management | PASS |
| Windows endpoint integration | PASS |
| Audit and database integrity | PASS |
| Tested administrator account lifecycle operations | PASS |
| Evidence-chain verification scenarios | PASS |
| UTC-to-EAT timestamp conversion | PASS |
| Forensic PDF timestamp validation | PASS |
| Audit PDF timestamp and evidence-hash validation | PASS |
| Scan-run migration and schema validation | PASS |
| Manual scan-run success, zero-device and failure handling | PASS |
| Scheduled scan-run controlled success and failure handling | PASS |
| Dashboard scan-history and empty-state rendering | PASS |
| Live network discovery under tested conditions | PASS |
| Live recurring systemd scheduler executions | PASS |

The results apply to the specific scenarios and environments described in this report. They should not be interpreted as proof that every possible security condition has been tested.

## 7. Limitations

The system has the following limitations:

1. **Network discovery:** Device discovery relies on information available through the host, including its local ARP table, and may not identify every device on a network.

2. **Network visibility:** Discovery results depend on the operating system, network configuration and current network activity.

3. **Network identifiers:** MAC addresses, IP addresses and hostnames are supporting metadata. They may change, be randomized, duplicated or become unavailable and do not independently prove endpoint identity.

4. **Vendor identification:** MAC manufacturer identification depends on available OUI information. Randomized or locally administered addresses may not provide reliable manufacturer information.

5. **Scheduled monitoring:** The system provides periodic network discovery rather than continuous packet-level monitoring. The recurring scheduler depends on the systemd user manager, an awake host and network availability.

6. **Administrator permissions:** The current prototype does not implement a complete role-based administrator hierarchy. Administrator account-management permissions require further review.

7. **Evidence integrity:** The evidence chain supports integrity verification for records covered by the implementation. It does not independently prove the factual accuracy of original observations or replace a complete legal chain-of-custody procedure.

8. **Research prototype:** The project is not a complete enterprise wireless intrusion detection and prevention platform.

9. **Production readiness:** Production deployment requires additional security hardening, including HTTPS configuration, access-control review, rate limiting, secure secret management, operational monitoring and broader deployment testing.

## 8. Conclusion

The testing activities demonstrate that the implemented system performs its principal network monitoring, scan-history management and endpoint identity functions under the tested conditions.

The HTTPS, enrollment, authentication, replay protection, identity lifecycle, Windows endpoint integration, audit logging, evidence-chain verification, database integrity and timestamp-handling tests produced the expected results.

The controlled scan-history tests confirmed the expected handling of manual and scheduled scan outcomes, including success, zero-device and failure scenarios.

Live testing also confirmed that the MAIN Kali Linux deployment could perform network discovery through its scheduled scanner. The systemd recurring scheduler completed two consecutive automatic executions successfully, recorded both executions in the MAIN SQLite scan history and remained active for subsequent scheduling.

The results support the functional objectives of the research prototype. However, periodic scanning is not continuous packet-level monitoring, and successful testing in the documented environments does not establish unrestricted production readiness.

Further testing across additional network environments, review of administrator permission boundaries and production-level security hardening would be necessary before operational deployment.


**End of Report**
