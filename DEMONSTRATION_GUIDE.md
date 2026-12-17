# DEMONSTRATION GUIDE

## Wi-Fi Security Monitoring and Forensic Analysis System

### 1. Demonstration Objective

This demonstration presents the main functions of the Wi-Fi Security System in a controlled network environment.

It shows how the system discovers network devices, identifies potentially unauthorized devices, supports administrator investigations, authenticates enrolled endpoints and preserves evidence for forensic review.

### 2. Demonstration Preparation

Before starting:

- Start the application and sign in as an administrator.

- Confirm that the monitoring network is available.

- Ensure that test devices are connected.

- Confirm that the scheduler is running if demonstrating automatic scans.

- Have an enrolled Windows endpoint available if demonstrating endpoint authentication.

Use only devices and networks authorized for the demonstration.

### 3. Demonstration Procedure

**Step 1: Dashboard**

Open the dashboard and explain the network monitoring overview, device information, security events and recent scan activity.

**Step 2: Device Discovery**

Perform a manual scan and show the devices discovered on the monitored network.

Explain that discovery depends on the monitoring host's network visibility.

**Step 3: Potentially Unauthorized Devices**

Show an unregistered test device classified as *Potentially Unauthorized*.

Explain that the classification prompts administrator review and does not automatically establish malicious activity.

**Step 4: Security Event Investigation**

Open a generated security event.

Show its available details, severity, investigation status and classification options. Demonstrate updating the investigation status.

**Step 5: Device Management**

Open Device Management and demonstrate reviewing a device and registering an approved test device.

**Step 6: Endpoint Identity Authentication**

Demonstrate the Windows endpoint enrollment and authentication process using an already prepared endpoint.

Show the administrator approval and successful authentication result.

Refer to the Windows Endpoint Enrollment Guide for the full procedure.

**Step 7: Scheduled Scanning**

Open the Scheduler page and show the enabled setting and configured scan interval.

Explain that the background scheduler operates separately from the web application.

**Step 8: Scan History**

Open Scan History and show recorded manual and scheduled scans.

Explain how scan records support monitoring and investigation.

**Step 9: Evidence Verification**

Open the Evidence Verification section and demonstrate checking the integrity of supported recorded evidence.

Explain the purpose of SHA-256 hash verification.

**Step 10: PDF Report Generation**

Open Reports, generate a forensic PDF report and show its contents.

Highlight the recorded device information, security events and available evidence details.

### 4. Expected Demonstration Outcomes

The demonstration should show that the prototype can:

- Discover host-visible network devices.

- Identify unregistered devices for administrator review.

- Record and support investigation of security events.

- Manage authorized devices.

- Authenticate approved endpoints using Ed25519.

- Run and record scheduled scans.

- Maintain verifiable integrity checks for supported evidence.

- Generate forensic PDF reports.

### 5. Demonstration Limitations

The system is a monitoring and forensic analysis prototype. It does not automatically block network devices or replace enterprise Wireless Intrusion Detection and Prevention Systems.

Device discovery depends on network visibility. Identity-correlation indicators do not independently prove MAC spoofing.

Demonstration results should be based on actual observations from the controlled test environment.

