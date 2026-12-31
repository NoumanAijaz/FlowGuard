# Security Policy

## Supported Versions

We provide security updates for the following versions of FlowGuard:

| Version | Supported          |
| ------- | ------------------ |
| 1.x     | :white_check_mark: |
| < 1.0   | :x:                |

---

## Security Model & Considerations

FlowGuard manages Windows Defender Firewall rules and performs process/network socket inspection. Key architectural and security controls include:

1. **Elevation & Build Modes (`--uac-admin`, `--onedir`, `--as-invoker`)**:
   - Standard standalone builds (`python build_exe.py`) embed a `--uac-admin` UAC manifest in `FlowGuard.exe` so Windows requests Administrator privileges required for `netsh advfirewall` rule management and full socket inspection.
   - Note the privilege boundary trade-off: `--uac-admin` runs the PyWebView/WebView2 interface and Python backend at High Integrity, and single-file `--onefile` builds extract runtime files into `%TEMP%\_MEI*` (which remains medium-integrity writable by the same user). For reduced local tampering surface, build with `python build_exe.py --onedir` (deploying to an administrator-protected folder such as `C:\Program Files\FlowGuard`) and/or `--as-invoker` (omitting automatic UAC elevation).
2. **Localhost Bridge & WebView2 Hardening**:
   - Instead of opening `file://` URLs or binding PyWebView's default predictable port (`127.0.0.1:42001`), FlowGuard starts an in-process `ThreadingHTTPServer` bound to `127.0.0.1` on an OS-assigned ephemeral port (`0`) before creating the window.
   - Only an explicit frontend asset allowlist (`index.html`, `style.css`, `script.js`, `chart.umd.min.js`) is served under a per-launch cryptographic URL token (`/{token}/`). Responses enforce `Host` header validation (`127.0.0.1:<port>` or `localhost:<port>`), `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and `Cache-Control: no-store`.
   - `ALLOW_FILE_URLS` and `ALLOW_DOWNLOADS` are disabled, inline `on*` DOM event handlers are removed, a `before_load` origin guard strips the bridge on unexpected navigation, and JS calls are exposed solely through a narrow `JsBridge` wrapper that excludes internal helpers, database checkpointing, and listener-disabling controls.
3. **Windows Defender Firewall & Global Lockdown**:
   - Per-application blocks create both outbound and inbound `netsh` rules (`FlowGuard_Block_<app>[<hash>]`) using strict rule-name validation, canonical executable paths, and core system-service safeguards (such as refusing `svchost.exe`).
   - Global Lockdown enforces `FlowGuard_Lockdown_Out` and `FlowGuard_Lockdown_In` across all profiles (`Domain`, `Private`, `Public`) with atomic rollback on failure, dual-rule status verification, and firewall health diagnostics (`get_firewall_health`) to warn when profiles are disabled or Group Policy (`AllowLocalFirewallRules=False`) blocks local rules.
   - As an application-layer Windows Defender Firewall controller, Lockdown does not intercept loopback (`127.0.0.0/8`, `::1`), Authenticated Bypass IPsec rules, disabled firewall services/profiles, third-party firewall overrides, kernel/NDIS/VPN drivers, Layer-2 protocols (ARP/EAPOL/LLDP), bridged VMs/WSL2, or early-boot traffic prior to `mpssvc` startup.
4. **Process Execution, Cleaner & Input Sanitization**:
   - System utilities (`netsh`, `arp`, `ping`, `powershell`, `explorer`) are resolved from Win32 system directories (`GetSystemDirectoryW` / `GetWindowsDirectoryW`) and executed with parameterized argument lists (`shell=False`).
   - Filesystem scanning and cleanup enforce fail-closed reparse-point/junction checks, hardlink guards, and protected-system-path exclusions. Speed Test enforces HTTPS-only redirects and blocks private/loopback/link-local IP targets. Process termination validates PID reuse via expected process name and creation timestamp.
5. **Data Privacy & Supply-Chain Integrity**:
   - All bandwidth metrics, preferences, and known-app records remain local on the user's machine (`%APPDATA%\FlowGuard\flowguard.db`). FlowGuard sends zero telemetry.
   - Release pipelines require pre-build tests and linting, pin GitHub Actions to full commit SHAs, disable UPX packing (`--noupx`), produce `FlowGuard.exe.sha256` checksums (with optional Authenticode signing via `FLOWGUARD_SIGN_CERT`), and emit SLSA build provenance attestations (`actions/attest-build-provenance`).

---

## Reporting a Vulnerability

If you discover a security vulnerability in FlowGuard, please **do not open a public issue**. Public issues expose users to risks before a fix can be prepared and released.

Instead, please report the vulnerability responsibly using **GitHub Private Vulnerability Reporting**:

1. Navigate to the **Security** tab of the [FlowGuard repository](https://github.com/NoumanAijaz/FlowGuard/security).
2. Click **"Report a vulnerability"** (or open a private advisory directly at `https://github.com/NoumanAijaz/FlowGuard/security/advisories/new`).

### What to Include in Your Report
- A detailed description of the vulnerability.
- Steps to reproduce the vulnerability (proof of concept, scripts, or screenshots).
- Potential impact and affected components.
- Any suggested mitigations or patches.

### Response Timeline
- We will acknowledge receipt of your vulnerability report within **48 hours**.
- We will provide an assessment and timeline for a fix within **7 days**.
- Once a fix is verified, a patched release will be published and credit will be given to the reporter (unless you request anonymity).
