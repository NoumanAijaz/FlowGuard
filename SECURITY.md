# Security Policy

## Supported Versions

We provide security updates for the following versions of FlowGuard:

| Version | Supported          |
| ------- | ------------------ |
| 1.x     | :white_check_mark: |
| < 1.0   | :x:                |

---

## Security Model & Considerations

FlowGuard manages Windows Defender Firewall rules and performs process/network socket inspection. As a result:

1. **Elevation & Privileges**: FlowGuard requests Windows Administrator privileges (via UAC manifest) to interact with the Windows Defender Firewall via `netsh` and registry settings.
2. **Process Execution Safety**: FlowGuard executes OS utilities using parameterized command arguments (`subprocess.run(['command', 'arg1', ...])`) rather than shell interpolation (`shell=True`), preventing command injection.
3. **Input Sanitization**: User inputs such as hostnames (for Ping and Speed Test) and application paths (for Firewall rules) are strictly validated and sanitized before passing to system APIs.
4. **Data Privacy**: All bandwidth metrics and process data remain strictly local on the user's machine (`%APPDATA%\FlowGuard\flowguard.db`). FlowGuard does not transmit telemetry or user statistics to external servers.

---

## Reporting a Vulnerability

If you discover a security vulnerability in FlowGuard, please **do not open a public issue**. Public issues expose users to risks before a fix can be prepared and released.

Instead, please report the vulnerability responsibly through one of the following methods:

1. **GitHub Private Vulnerability Reporting**:
   Navigate to the **Security** tab of the repository and click **"Report a vulnerability"**.
2. **Email**:
   If private vulnerability reporting is unavailable, contact the project maintainers directly via email with the subject line `[SECURITY] FlowGuard Vulnerability Report`.

### What to Include in Your Report
- A detailed description of the vulnerability.
- Steps to reproduce the vulnerability (proof of concept, scripts, or screenshots).
- Potential impact and affected components.
- Any suggested mitigations or patches.

### Response Timeline
- We will acknowledge receipt of your vulnerability report within **48 hours**.
- We will provide an assessment and timeline for a fix within **7 days**.
- Once a fix is verified, a patched release will be published and credit will be given to the reporter (unless you request anonymity).
