# Testing and Validation Report

## Project Information

**Project Title:** Wi-Fi Security Monitoring and Forensic Analysis for Unauthorized Device Detection

**Project Area:** Cybersecurity and Digital Forensics

**Test Date:** 30 November 2026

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

The HTTPS, enrollment, authentication, replay protection, identity lifecycle, audit logging, and database integrity tests produced the expected results.

The project therefore meets the tested functional and security objectives of the research prototype. Further testing in additional network environments and production-level security hardening would be necessary before operational deployment.

---

**End of Report**
