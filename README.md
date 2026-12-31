<p align="center">
  <img src="logo.png" alt="FlowGuard Logo" width="120" height="120">
</p>

<h1 align="center">FlowGuard</h1>

<p align="center">
  <strong>A lightweight, modern network monitoring and firewall utility for Windows.</strong>
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-AGPL_3.0-blue.svg" alt="License: AGPL 3.0"></a>
  <img src="https://img.shields.io/badge/Python-3.8%2B-blue?logo=python&logoColor=white" alt="Python 3.8+">
  <img src="https://img.shields.io/badge/Platform-Windows_10_%7C_11-0078D6?logo=windows&logoColor=white" alt="Platform: Windows 10 | 11">
  <a href="https://github.com/NoumanAijaz/FlowGuard/actions/workflows/ci.yml"><img src="https://img.shields.io/badge/CI-Passing-brightgreen?logo=github-actions&logoColor=white" alt="CI Status"></a>
  <a href="https://github.com/NoumanAijaz/FlowGuard/releases"><img src="https://img.shields.io/badge/Release-v1.0.0-orange" alt="Latest Release"></a>
</p>

---

## Overview

**FlowGuard** gives you full visibility and granular control over your PC's network traffic in a clean, modern interface. Built with a high-performance **Python** backend and a responsive **HTML5/CSS3/Vanilla JS** desktop interface powered by [PyWebView](https://pywebview.flowrl.com/), FlowGuard pairs lightweight real-time telemetry with native **Windows Defender Firewall** integration.

Whether you want to monitor bandwidth consumption, block abusive background processes, scan your local subnet, benchmark your internet connection, or reclaim disk space from browser caches, FlowGuard handles it without bloat.

---

## Key Features

- **Live Traffic Dashboard**: Real-time upload and download bandwidth charts powered by offline-bundled Chart.js.
- **Per-Application Traffic**: Track instantaneous transfer rates for active network applications with clickable column sorting.
- **Application Firewall Control**: Block or unblock network access for individual applications with a single toggle. Creates both **outbound and inbound** Windows Defender Firewall rules bound to the canonical executable path (protecting core system services such as `svchost.exe`).
- **Global Lockdown Mode**: Apply persistent outbound and inbound Windows Defender Firewall block rules (`FlowGuard_Lockdown_Out` and `FlowGuard_Lockdown_In`) across all profiles with one click during emergencies, with firewall profile/GPO health diagnostics and `--reset-lockdown` CLI recovery.
- **Process Inspection & Control**: Right-click any running process to view live remote socket connections (IPs/ports), locate its executable on disk, or terminate unresponsive tasks (with PID-reuse protection via process name and creation time checks).
- **Bandwidth Usage Analytics**: Inspect daily totals (Today, Last 7 Days, Last 30 Days), visualize usage history, export records to CSV, and set customizable daily data-cap alerts.
- **Network Tools**:
  - **Speed Test**: Measure your actual download throughput against regional HTTPS CDN test endpoints with redirect/SSRF validation.
  - **Ping Tool**: Measure latency, packet loss, and jitter with locale-independent output parsing.
  - **Subnet Device Scanner**: Discover local network devices via ARP/neighbor sweep.
- **System Optimizer**: Scan and clean junk files and caches from Google Chrome, Microsoft Edge, Mozilla Firefox, Brave, Opera, Vivaldi, DirectX shader caches, and Windows temporary folders with fail-closed symlink/junction protection.
- **Accessibility & Themes**: Built-in Dark and Light themes, high-contrast accessibility mode, configurable polling intervals, and Windows startup toggle.
- **Zero-Install Standalone Executable**: Compile into a single self-contained `.exe` with UAC elevation and SHA-256 verification, or build a hardened `--onedir` / `--as-invoker` package.

---

## Architecture & Tech Stack

```mermaid
flowchart TD
    subgraph Frontend ["Desktop UI (PyWebView Engine)"]
        UI["index.html + style.css"]
        JS["script.js (CSP-compliant DOM + Event Listeners)"]
        CHART["chart.umd.min.js (Offline Chart.js)"]
    end

    subgraph Backend ["Python 3 Core (app.py)"]
        HTTP["Localhost Tokenized HTTP Server (127.0.0.1:ephemeral/token)"]
        API["JsBridge Allowlist -> Api"]
        MON["psutil Network & Process Monitor"]
        FW["Windows Defender Firewall Manager (netsh)"]
        DB["SQLite Storage (%APPDATA%/FlowGuard/flowguard.db)"]
        SYS["System Cache & ARP Scanner"]
    end

    UI <-->|"Allowlisted Assets + CSP"| HTTP
    JS <-->|"Origin-Verified JSON-RPC Bridge"| API
    API --> MON
    API --> FW
    API --> DB
    API --> SYS
```

---

## Prerequisites

- **Operating System**: Windows 10 or Windows 11 (64-bit recommended).
- **Python**: Version 3.8 or newer (CI tested on Python 3.10, 3.11, and 3.12).
- **Node.js**: Version 20 or newer (optional; required for running frontend JavaScript syntax and unit tests).
- **Permissions**: **Administrator Privileges** (required to manage Windows Defender Firewall rules and inspect system sockets).

---

## Quick Start

### Running from Source

1. **Clone the repository**:
   ```bash
   git clone https://github.com/NoumanAijaz/FlowGuard.git
   cd FlowGuard
   ```

2. **Create and activate a virtual environment**:
   ```bash
   python -m venv .venv
   .venv\Scripts\activate
   ```

3. **Install dependencies**:
   ```bash
   pip install -r requirements.txt
   ```

4. **Launch FlowGuard** (ensure your terminal/IDE is run as **Administrator**):
   ```bash
   python app.py
   ```

---

## Building the Standalone Executable

FlowGuard includes an automated build script using PyInstaller that packages the Python runtime, PyWebView interface, and runtime assets (`index.html`, `style.css`, `script.js`, `chart.umd.min.js`, and optional `icon.ico`) without UPX packing (`--noupx`):

```bash
# 1. Install pinned build and development dependencies
pip install -r requirements-dev.txt

# 2. Run the default build script (--onefile + --uac-admin)
python build_exe.py
```

By default, the compiled binary and its SHA-256 checksum are written to:
```text
dist/FlowGuard.exe
dist/FlowGuard.exe.sha256
```

When launched, the default `FlowGuard.exe` triggers Windows User Account Control (UAC) to request the administrative privileges needed for firewall rule creation.

### Build Options

- **`--onedir`**: Build an extracted directory bundle (`dist/FlowGuard/FlowGuard.exe`) instead of a single-file binary. This avoids runtime extraction to `%TEMP%\_MEIxxxxx` and is recommended when deploying into an administrator-protected directory such as `C:\Program Files\FlowGuard`.
- **`--as-invoker`**: Omit the `--uac-admin` manifest so the built executable runs at the caller's privilege level instead of prompting for UAC on launch (note that firewall changes and privileged socket inspection still require elevation).
- **`--auto-install`**: Automatically run `pip install pyinstaller==6.10.0` if PyInstaller is missing (disabled by default; install dependencies explicitly via `pip install -r requirements-dev.txt`).

```bash
# Example: hardened directory bundle without automatic UAC manifest
python build_exe.py --onedir --as-invoker
```

### Checksum Verification & Optional Authenticode Signing

Every build generates a companion `.sha256` file alongside the executable:
```powershell
Get-FileHash dist\FlowGuard.exe -Algorithm SHA256
```

To Authenticode-sign the binary before checksum generation on Windows, configure `FLOWGUARD_SIGN_CERT` (path to a `.pfx`/`.p12` file or a 40-character SHA-1 certificate thumbprint) and ensure `signtool.exe` is available (optionally setting `FLOWGUARD_SIGN_PASSWORD`, `FLOWGUARD_TIMESTAMP_URL`, or `FLOWGUARD_SIGNTOOL`).

---

## Running Automated Tests

FlowGuard includes Python backend/regression unit tests, linting, and JavaScript frontend unit tests:

```bash
# Validate Python syntax
python -m py_compile app.py build_exe.py

# Lint Python code
python -m flake8 app.py build_exe.py tests --max-line-length=120

# Run Python unit tests using unittest (or pytest)
python -m unittest discover -s tests -p "test_*.py"
pytest tests

# Validate JavaScript syntax and run frontend unit tests
node --check script.js
node --test tests/test_script.cjs
```

---

## Project Structure

```text
FlowGuard/
├── .github/
│   ├── ISSUE_TEMPLATE/
│   │   ├── bug_report.md
│   │   ├── feature_request.md
│   │   └── config.yml
│   ├── workflows/
│   │   ├── ci.yml                 # Automated Python/JS syntax, lint, and unit tests
│   │   └── build.yml              # Pre-build tests, Windows .exe build, provenance & release
│   └── pull_request_template.md
├── tests/
│   ├── __init__.py
│   ├── test_flowguard.py          # Core backend and API unit test suite
│   ├── test_review_regressions.py # Regression and security hardening test suite
│   └── test_script.cjs            # Frontend JavaScript unit tests (Node test runner)
├── app.py                         # Python backend, HTTP asset server & JsBridge
├── build_exe.py                   # Hardened PyInstaller build & checksum script
├── chart.umd.min.js               # Offline Chart.js bundle
├── icon.ico                       # Executable and window icon
├── index.html                     # Frontend single-page layout (CSP-hardened)
├── logo.png                       # README branding asset (not bundled at runtime)
├── script.js                      # Frontend application logic
├── style.css                      # Modern dark/light stylesheet
├── requirements.txt               # Pinned production Python dependencies
├── requirements-dev.txt           # Pinned build and development dependencies
├── .gitattributes                 # Cross-platform LF line ending normalization
├── .gitignore                     # Git ignore rules for builds, caches, and DBs
├── CONTRIBUTING.md                # Contribution guidelines
├── CODE_OF_CONDUCT.md             # Contributor Covenant Code of Conduct
├── SECURITY.md                    # Security policy and vulnerability reporting
└── LICENSE                        # GNU AGPL-3.0 License
```

---

## Data & Configuration Storage

FlowGuard stores persistent user data in the Windows roaming profile:

```text
%APPDATA%\FlowGuard\flowguard.db
```

This ensures write stability across standard installs (`C:\Program Files`), maintains user isolation on multi-user systems, and survives application updates.

---

## Security & Privacy

- **Local-Only**: FlowGuard does **not** collect telemetry, track usage, or transmit your network activity to external servers. All metrics remain on your local machine; outbound network requests occur only when explicitly triggered by the user (Speed Test or Ping).
- **Application Firewall Isolation**: Blocking an application creates both **outbound and inbound** Windows Defender Firewall block rules (`FlowGuard_Block_<app>[<hash>]`) bound to the canonical executable path. Core system binaries such as `svchost.exe` are protected from per-app blocking.
- **Global Lockdown Scope & Limitations**: Global Lockdown adds persistent `FlowGuard_Lockdown_Out` and `FlowGuard_Lockdown_In` block rules across all Windows Defender Firewall profiles (`Domain`, `Private`, `Public`). When Windows Defender Firewall is enabled and local rules are permitted, this blocks standard host Win32 IPv4/IPv6 unicast and multicast traffic (including DNS, mDNS, and outbound DHCP). However, Windows Defender Firewall rules do **not** block traffic if:
  - Windows Defender Firewall (`mpssvc` / `BFE`) or the active network profile is disabled, overridden by a third-party firewall, or ignores local rules via Group Policy (`AllowLocalFirewallRules=False`);
  - Traffic uses loopback (`127.0.0.0/8`, `::1`), Authenticated Bypass IPsec rules, kernel/NDIS/VPN filter drivers, or Layer-2 protocols (such as ARP, EAPOL, or LLDP);
  - Traffic traverses externally bridged Hyper-V/VM/WSL2 switches not filtered by host `mpssvc`, or occurs during early boot before `mpssvc` initializes.
  - Use `FlowGuard.exe --reset-lockdown` (or `python app.py --reset-lockdown`) from an elevated terminal if you ever need emergency Lockdown removal outside the UI.
- **Desktop Bridge & Command Safety**: The PyWebView UI is served from an in-process HTTP server bound to `127.0.0.1` on an ephemeral port under a per-launch random URL token (`/{token}/`) with strict `Content-Security-Policy` headers, `ALLOW_FILE_URLS=False`, origin verification, and a narrow `JsBridge` allowlist. System utilities are resolved from Win32 system directories and executed with parameterized argument lists (`shell=False`).

For more details or to report security issues, refer to [SECURITY.md](SECURITY.md).

---

## Contributing

We welcome pull requests, bug reports, and suggestions! Please read our [CONTRIBUTING.md](CONTRIBUTING.md) guide and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) before submitting changes.

---

## License

This project is licensed under the **GNU Affero General Public License v3.0 (AGPL-3.0)**. See the [LICENSE](LICENSE) file for the full text.
