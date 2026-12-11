![banner](docs/banner.png)

## Architecture

![architecture](docs/architecture.png)

## Demo

![demo](docs/demo.png)

> 🇪🇸 Read this in [Spanish](README.md)

# SafeScan

SafeScan audits CyberArk safes and detects unrotated accounts, orphaned safes, and excessive permissions through the PVWA REST API. It is a command-line tool designed for security teams that need to verify the configuration of their CyberArk environment without relying on manual reviews.

## Motivation

CyberArk is a critical component in many organizations, but its configuration tends to drift over time. Accounts stop rotating, safes are left without active owners, and permissions accumulate beyond what is necessary. SafeScan automates the detection of these issues, providing a clear and actionable report that can be integrated into audit workflows.

The tool is built with a modular architecture: a CLI, an asynchronous API client, a set of independent detectors, and a reporting layer. This separation makes it easy to extend or customize each part according to specific needs.

## Requirements

- Python 3.11 or higher
- Access to a CyberArk PVWA instance (for real audits)
- Valid credentials with permissions to read safes and accounts

## Installation

1. Clone the repository:

   ```bash
   git clone https://github.com/javiergarrido/safescan.git
   cd safescan
   ```

2. Create a virtual environment and install dependencies:

   ```bash
   python -m venv .venv
   source .venv/bin/activate
   pip install -r requirements.txt
   ```

3. Configure the connection parameters using environment variables (see `.env.example` if provided, or set them directly):

   ```bash
   export PVWA_URL="https://pvwa.example.com"
   export PVWA_AUTH_TYPE="cyberark"  # or "ldap", "radius"
   export PVWA_USERNAME="your_user"
   export PVWA_PASSWORD="your_password"
   ```

   Alternatively, you can pass these values as command-line options.

## Quick Usage

SafeScan provides three main commands: `audit`, `auth`, and `mock`.

### Audit

Run a full audit against a PVWA instance:

```bash
python src/main.py audit --url https://pvwa.example.com --username admin --password secret
```

You can filter by safe name pattern and specify the rotation threshold in days:

```bash
python src/main.py audit --url https://pvwa.example.com --username admin --password secret --safe-pattern "Prod-*" --rotation-days 60
```

The output can be formatted as a table (default), JSON, or HTML:

```bash
python src/main.py audit --url https://pvwa.example.com --username admin --password secret --output json
```

### Auth

Test authentication against PVWA without running a full audit:

```bash
python src/main.py auth --url https://pvwa.example.com --username admin --password secret --auth-type ldap
```

### Mock Server

Start a local mock server that emulates the PVWA REST API with fictitious data. This is useful for demos and testing without a real CyberArk license:

```bash
python src/main.py mock --port 8000
```

Then run an audit against the mock server:

```bash
python src/main.py audit --url http://localhost:8000 --username admin --password secret
```

## Detected Findings

SafeScan identifies three types of issues:

### Orphaned Safes

A safe is considered orphaned if it has no active member with the Owner role. This means no one is responsible for managing its permissions, which can lead to unauthorized access or unmonitored changes.

### Unrotated Accounts

Accounts whose `lastModifiedTime` exceeds a configurable threshold (default 90 days) are flagged. Regular rotation is a key security control, and stale accounts may indicate a broken rotation process or a compromised credential.

### Excessive Permissions

SafeScan analyzes the permissions granted to members and detects dangerous combinations, especially on production safes (identified by a configurable pattern). The following combinations are considered excessive:

| Permission Combination | Risk |
|------------------------|------|
| ManageSafeMembers + Delete | A user can remove members and delete the safe, potentially covering tracks. |
| UseAccounts + RetrieveAccounts | A user can use and retrieve credentials, increasing the risk of credential theft. |
| ManageSafe + ManageSafeMembers | A user can modify safe properties and membership, bypassing controls. |
| ApproveAuthorizations + ManageSafeMembers | A user can approve their own requests and manage members, leading to privilege escalation. |

These combinations are evaluated only on safes that match the production pattern (default: `*Prod*`).

## MITRE ATT&CK Mapping

The findings detected by SafeScan can be mapped to the following MITRE ATT&CK techniques:

- **T1078 - Valid Accounts**: Unrotated accounts and excessive permissions may allow attackers to use valid credentials for persistence and lateral movement.
- **T1098 - Account Manipulation**: Orphaned safes and excessive permissions (e.g., ManageSafeMembers) enable attackers to manipulate accounts and permissions.
- **T1555 - Credentials from Password Stores**: Excessive permissions like RetrieveAccounts can lead to credential dumping from the safe.
- **T1562 - Impair Defenses**: The ability to delete safes or modify permissions can be used to impair security controls.

## Mock Server

The mock server is a FastAPI application that emulates the PVWA REST API. It includes endpoints for authentication, safes, accounts, and members, and returns predefined data. This allows you to test SafeScan without a real CyberArk environment.

To start the mock server:

```bash
python src/main.py mock --host 0.0.0.0 --port 8000
```

The server will run until interrupted. You can then point SafeScan to `http://localhost:8000`.

## License

This project is licensed under the MIT License. See the [LICENSE](LICENSE) file for details.

---

Developed by Javier Garrido Ortiz.