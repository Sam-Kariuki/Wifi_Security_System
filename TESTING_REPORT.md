# TESTING REPORT

## Wi-Fi Security Monitoring and Forensic Analysis System

### 1. Introduction

This report summarises the testing and validation of the Wi-Fi Security Monitoring and Forensic Analysis System.

Testing focused on device discovery, security-event handling, endpoint authentication, scheduled scanning, evidence integrity, database reliability and cross-platform components.

Tests were conducted in a controlled environment using Kali Linux and a Windows endpoint.

### 2. Testing Environment

| **Component** | **Environment** |
| :-: | :-: |
| Main application | Kali Linux |
| Application framework | Python and Flask |
| Database | SQLite |
| Endpoint validation | Windows 10 Pro |
| Endpoint authentication | Ed25519 |
| Report generation | ReportLab |
| Scheduler | Python scheduling service and operating-system integration |


### 3. Functional and Security Testing

The following areas were tested:

- Device discovery and registration.

- Classification of unregistered devices as Potentially Unauthorized.

- Security-event creation and investigation.

- Administrator and device-management functions.

- Endpoint enrollment and administrator approval.

- Ed25519 challenge-response authentication.

- Scan history and scheduled scanning.

- Evidence-chain integrity verification.

- Forensic PDF report generation.

- Database integrity and application compilation checks.

Earlier functional testing recorded 14 test cases with all 14 passing. A separate security-validation exercise covered 10 areas.

Additional milestone test batches included:

- Certificate-management tests: 7 passed.

- OUI portability tests: 8 passed.

- Device-identity tests: 9 passed.

Full regression results were recorded at different development milestones: 22/22, 30/30 and 39/39 respectively. These are milestone-specific results and should not be added together as one cumulative test count.

### 4. Cross-Platform Validation

**Kali Linux**

The main Flask application and monitoring functions were validated in the Kali Linux environment.

The recurring scheduler service was installed and run successfully. Database records confirmed successful scheduled scans using the configured five-minute interval.

**Windows**

The Windows endpoint was validated using Windows 10 Pro.

Testing confirmed:

- Endpoint key provisioning and protection.

- HTTPS communication with the test server.

- Certificate trust.

- Successful Ed25519 authentication.

- Rejection of invalid passphrases, unknown or suspended identities and replayed challenges.

The Windows Task Scheduler integration has been implemented and its complete runtime operation has been independently validated.

### 5. Evidence and Database Validation

The evidence verification process successfully verified a recorded evidence chain containing 193 hash-chain records and 189 database comparisons

A database comparison successfully checked `DEVICE_OBSERVATION` records.

The main SQLite database integrity check returned `ok`.

### 6. Test Results Summary

| **Test area** | **Result** |
| :-: | :-: |
| Main application on Kali Linux | Validated |
| Functional test batch | 14/14 passed |
| Certificate-management test batch | 7/7 passed |
| OUI portability test batch | 8/8 passed |
| Device-identity test batch | 9/9 passed |
| Linux recurring scheduler | Validated |
| Windows endpoint authentication | Validated |
| Windows scheduler runtime | Validated |
| Full Windows Flask hosting | Validated |
| Database integrity check | Passed |
| Evidence-chain verification | Passed within tested scope |


**Further Recommended Tests**

|  | **Recommended Area** | **Result** |
| - | :-: | :-: |
| 1 | Detect and appropriately handle randomized or locally administered MAC addresses. | Implemented; cautious classification and severity handling. |
| 2 | Improve network device discovery and coverage, including active discovery. | ARP and active discovery implemented. |
| 3 | Introduce appropriate severity levels for detected security events. | Implemented; Low, Medium and High severity levels. |
| 4 | Improve MAC spoofing detection through device identity correlation. | Implemented; identity-correlation indicators provide warnings. |
| 5 | Ensure that authorizing a device appropriately resolves its associated security events. | Implemented; original observations are preserved. |
| 6 | Provide appropriate dashboard actions for investigating and managing detected devices. | Implemented; investigation and device management supported. |
| 7 | Implement configurable recurring network scanning across Windows and Linux. | **Implemented and tested on both Windows and Kali Linux.** |
| 8 | Provide an evidence verification page to check evidence integrity. | Implemented and tested. |
| 9 | Compare stored database records against generated forensic evidence. | **Implemented and tested.** Database-to-evidence comparison detected a modified DEVICE\_OBSERVATION record, reporting a mismatch while hash-chain verification remained valid. |
| 10 | Provide external evidence anchoring to strengthen evidence integrity. | Local manifest creation and verification implemented; independent trusted external anchoring not established. |
| 11 | Improve forensic PDF report metadata and evidence information. | PDF generation implemented; comprehensive verification of all metadata fields remains outstanding. |
| 12 | Implement secure endpoint enrollment and cryptographic authentication. | Implemented using Ed25519, enrollment codes, invitations and administrator approval. |
| 13 | Improve Windows compatibility and support Windows environments. | Windows endpoint provisioning, HTTPS and authentication validated.  |
| 14 | Provide a first-run setup process for initial administrator configuration. | Implemented; deployment validation requires confirmation. |
| 15 | Improve administrator invitations, roles and account-management controls. | Implemented; complete role-permission coverage requires confirmation. |
| 16 | Improve hostname discovery and recording for detected devices. | Implemented using available hostname discovery methods; results depend on network visibility. |
| 17 | Associate discovered devices and security events with their respective scan runs. | Implemented for manual and scheduled scans. |
| 18 | Ensure consistent East Africa Time (EAT) presentation while storing timestamps in UTC. | Implemented; exhaustive validation across all pages and exports remains outstanding. |
| 19 | Handle devices whose hostnames cannot be discovered. | Implemented; unavailable hostname information is handled. |
| 20 | Introduce device ownership categories, including School, Staff, Student and Visitor. | Implemented. |
| 21 | Provide a way to reset or remove evaluation data for controlled testing. | Implemented; exact workflow requires confirmation. |
| 22 | Improve session security, including secure cookie handling. | Session controls implemented; dynamic Secure-cookie enforcement not confirmed. |


### 7. Limitations and Further Evaluation

The prototype has the following limitations:

- Device discovery is limited to devices visible to the monitoring host.

- Detection of an unregistered device does not automatically prove malicious activity.

- The prototype does not automatically block or disconnect network devices.

- Evidence verification is limited to the implemented integrity mechanisms.

- Device endpoint enrollment is limited to windows PCs and Phone enrollment is still an area of research.

### 8. Conclusion

Testing demonstrated that the prototype performs its principal monitoring, investigation, endpoint authentication and evidence-management functions in the validated environment.

The results support its use as a lightweight Wi-Fi security monitoring and forensic analysis prototype for a controlled senior-school network.

