# INSTALLATION GUIDE

## Wi-Fi Security Monitoring and Forensic Analysis System

### 1. Introduction

This guide explains how to install and start the Wi-Fi Security System on Kali Linux and Windows.

The system provides a graphical dashboard for monitoring network devices, investigating security events, managing authorized devices, scheduling scans and generating forensic reports.

**Requirements**

- Kali Linux or Windows 10/11.

- Python 3 installed.

- Git installed.

- Network connection.

- Administrator access for initial system configuration.

### 2. Installation on Kali Linux

**Step 1: Open the terminal**

Clone the project and enter its directory:

```
git clone https://github.com/Sam-Kariuki/Wifi_Security_System.git

cd Wifi_Security_System
```

**Step 2: Create the Python environment**

```
python3 -m venv .venv

source .venv/bin/activate
```

**Step 3: Install dependencies**

```
python -m pip install --upgrade pip

pip install -r requirements.txt
```

**Step 4: Start the application**

```
python app.py
```

Open the address displayed by the application in your web browser. If HTTPS is configured, use the HTTPS address.

### 3. Installation on Windows

**Step 1: Install the requirements**

Install Python and Git, ensuring Python is available from the command line.

**Step 2: Download the project**

Open PowerShell and run:

```
git clone https://github.com/Sam-Kariuki/Wifi_Security_System.git

cd Wifi_Security_System
```

**Step 3: Create and activate the Python environment**

```
py -m venv .venv-windows

.\.venv-windows\Scripts\Activate.ps1
```

If PowerShell prevents activation, use the environment's Python executable directly in the next steps.

**Step 4: Install dependencies**

```
python -m pip install --upgrade pip

pip install -r requirements.txt
```

**Step 5: Start the application**

```
python app.py
```

Open the application address in a web browser.

### 4. Initial System Setup

When the application starts for the first time:

1. Open the application in your browser.

2. Follow the initial administrator setup instructions.

3. Create the administrator account.

4. Sign in using your account.

5. Open the dashboard to begin using the system.

Keep administrator credentials private.

### 5. Using the Graphical Interface

After signing in, users can perform the main activities through the dashboard:

- **Dashboard:** View network monitoring information and device summaries.

- **Device Management:** View discovered devices and manage authorized devices.

- **Security Events:** Review and investigate potentially unauthorized devices.

- **Scan History:** Review previous network scans.

- **Scheduler:** Enable or disable recurring scans and select an available interval.

- **Evidence Verification:** Check the integrity of recorded evidence.

- **Reports:** Generate and download forensic PDF reports.

Unregistered devices are classified as *Potentially Unauthorized*. This classification indicates that an administrator should review the device; it does not automatically prove malicious activity.

### 6. Important Notes

- The application requires appropriate network access to discover devices.

- HTTPS should be configured and trusted when accessing the system from another computer.

- The application database and generated evidence should be protected from unauthorized access.

- Recurring scans use a separate scheduler service. Follow the platform-specific scheduler instructions when enabling automatic scans.

- Windows endpoint enrollment and authentication are supported. The Windows scheduler installation is provided separately.

- The Windows installation procedure should be validated on the intended Windows server environment before being treated as a tested deployment.

For assistance, consult the User Guide and Windows Endpoint Enrollment Guide.

