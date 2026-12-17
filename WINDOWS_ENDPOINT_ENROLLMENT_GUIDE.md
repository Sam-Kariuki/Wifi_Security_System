# WINDOWS ENDPOINT ENROLLMENT GUIDE

## Wi-Fi Security Monitoring and Forensic Analysis System

### 1. Introduction

This guide explains how to register a Windows computer as a trusted endpoint in the Wi-Fi Security System.

The system uses Ed25519 cryptographic keys to establish endpoint identity and authenticate enrolled devices.

**Requirements**

- A supported Windows computer.

- Python installed.

- Access to the Wi-Fi Security System server.

- An administrator-issued enrollment invitation or numeric enrollment code.

- The server's trusted CA certificate when HTTPS certificate verification requires it.

For main application installation, refer to the Installation Guide.

### 2. Prepare the Windows Endpoint

Open PowerShell in the project directory and activate the endpoint's Python environment.

Confirm that the required dependencies are installed:

```
python -m pip install -r requirements.txt
```

The endpoint uses a local key manager to protect its private key. Keep the private key on the Windows computer and never share it with the server administrator.

### 3. Generate the Endpoint Identity

Run:

```
python -m endpoint_agent provision
```

Follow the prompts to create and confirm a strong passphrase.

The system generates an Ed25519 key pair and displays the public-key information.

Keep the passphrase confidential. The private key must remain protected on the endpoint.

### 4. Enroll the Windows Device

Run:

```
python -m endpoint_agent enroll
```

Follow the prompts to provide:

- The Wi-Fi Security System server address.

- The trusted CA certificate path, if required.

- A device name.

- The administrator-issued invitation token or numeric enrollment code.

The endpoint submits its public key for registration.

Enrollment does not automatically authorize the device. An administrator must approve the new identity through the system.

### 5. Administrator Approval

The system administrator reviews the enrollment request through the application.

The endpoint identity follows these states:

| **Status** | **Meaning** |
| :-: | :-: |
| PENDING | Awaiting administrator approval. |
| ACTIVE | Approved and permitted to authenticate. |
| SUSPENDED | Temporarily prevented from authenticating. |
| REVOKED | Permanently withdrawn from use. |

Once approved, the Windows endpoint can authenticate.

### 6. Authenticate the Windows Endpoint

Run:

```
python -m endpoint_agent authenticate
```

Enter the private-key passphrase when prompted.

The endpoint performs Ed25519 challenge-response authentication with the server.

A successful authentication confirms that the enrolled endpoint possesses the corresponding private key and that the server accepted the authentication request.

### 7. Recovering Endpoint Configuration

If the original key pair still exists but the endpoint configuration file is missing, run:

```
python -m endpoint_agent recover-config
```

Follow the prompts to restore the configuration using the existing identity information.

Do not generate a new key pair or enroll again when the original key pair is still available.

### 8. Security and Troubleshooting

- Never send private keys or passphrases to another person.

- Keep the endpoint key directory protected.

- Use the correct server address and trusted CA certificate.

- Check that the endpoint identity is ACTIVE before authentication.

- Confirm that the server is reachable over HTTPS.

- If authentication fails, check the passphrase, server address, certificate trust and identity status.

- Contact the system administrator if the identity is suspended or revoked.

**Important:** MAC addresses and IP addresses are network identifiers, not cryptographic proof of endpoint identity. Ed25519 authentication provides stronger identity verification for enrolled devices.

