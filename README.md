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
  <a href="https://github.com/your-username/FlowGuard/actions/workflows/ci.yml"><img src="https://img.shields.io/badge/CI-Passing-brightgreen?logo=github-actions&logoColor=white" alt="CI Status"></a>
  <a href="https://github.com/your-username/FlowGuard/releases"><img src="https://img.shields.io/badge/Release-v1.0.0-orange" alt="Latest Release"></a>
</p>

---

## Overview

**FlowGuard** gives you full visibility and granular control over your PC's network traffic in a clean, modern interface. Built with a high-performance **Python** backend and a responsive **HTML5/CSS3/Vanilla JS** desktop interface powered by [PyWebView](https://pywebview.flowrl.com/), FlowGuard pairs lightweight real-time telemetry with native **Windows Defender Firewall** integration.

Whether you want to monitor bandwidth consumption, block abusive background processes, scan your local subnet, benchmark your internet connection, or reclaim disk space from browser caches, FlowGuard handles it without bloat.

---

## Key Features

- **Live Traffic Dashboard**: Real-time upload and download bandwidth charts powered by offline-bundled Chart.js.
- **Per-Application Traffic**: Track instantaneous transfer rates for active network applications with clickable column sorting.
- **Application Firewall Control**: Block or unblock internet access for individual applications with a single toggle. Integrates directly with Windows Defender Firewall rules.
- **Global Lockdown Mode**: Cut all outbound/inbound network traffic with one click during emergencies. Restores automatically across restarts.
- **Process Inspection & Control**: Right-click any running process to view live remote socket connections (IPs/ports), locate its executable on disk, or terminate unresponsive tasks.
- **Bandwidth Usage Analytics**: Inspect daily totals (Today, Last 7 Days, Last 30 Days), visualize usage history, export records to CSV, and set customizable daily data-cap alerts.
- **Network Tools**:
  - **Speed Test**: Measure your actual download throughput against reliable regional CDN test endpoints.
  - **Ping Tool**: Measure latency, packet loss, and jitter with locale-independent output parsing.
  - **Subnet Device Scanner**: Discover local network devices via ARP sweep.
- **System Optimizer**: Scan and clean junk files and caches from Google Chrome, Microsoft Edge, Mozilla Firefox, Brave, Opera, Vivaldi, DirectX shader caches, and Windows temporary folders.
- **Accessibility & Themes**: Built-in Dark and Light themes, high-contrast accessibility mode, configurable polling intervals, and Windows startup toggle.
- **Zero-Install Standalone Executable**: Compile into a single, self-contained `.exe` with automatic UAC elevation.

---

## Architecture & Tech Stack

```mermaid
flowchart TD
    subgraph Frontend ["Desktop UI (PyWebView Engine)"]
        UI["index.html + style.css"]
        JS["script.js"]
        CHART["chart.umd.min.js (Offline Chart.js)"]
    end

    subgraph Backend ["Python 3 Core (app.py)"]
        API["Api Bridge (pywebview.js_api)"]
        MON["psutil Network & Process Monitor"]
        FW["Windows Defender Firewall Manager (netsh)"]
        DB["SQLite Storage (%APPDATA%/FlowGuard/flowguard.db)"]
        SYS["System Cache & ARP Scanner"]
    end

    JS <-->|"JSON-RPC Bridge"| API
    API --> MON
    API --> FW
    API --> DB
    API --> SYS
```

---

## Prerequisites

- **Operating System**: Windows 10 or Windows 11 (64-bit recommended).
- **Python**: Version 3.8 or newer (tested on Python 3.10, 3.11, and 3.12).
- **Permissions**: **Administrator Privileges** (required to manage Windows Defender Firewall rules and inspect system sockets).

---

## Quick Start

### Running from Source

1. **Clone the repository**:
   ```bash
   git clone https://github.com/your-username/FlowGuard.git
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

FlowGuard includes an automated build script using PyInstaller that packages the Python runtime, PyWebView interface, and all assets into a single executable with UAC elevation:

```bash
# 1. Install development dependencies
pip install -r requirements-dev.txt

# 2. Run the build script
python build_exe.py
```

The compiled binary will be placed at:
```text
dist/FlowGuard.exe
```

When launched, `FlowGuard.exe` will automatically trigger Windows User Account Control (UAC) to request the administrative privileges needed for firewall rule creation.

---

## Running Automated Tests

FlowGuard includes unit tests covering database schema migrations, API input validation, cache scanning, and build assets:

```bash
# Run tests using unittest
python -m unittest discover tests

# Or using pytest
pytest tests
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
│   │   ├── ci.yml                 # Automated Python syntax and unit tests
│   │   └── build.yml              # Automated Windows .exe compilation & release
│   └── pull_request_template.md
├── tests/
│   ├── __init__.py
│   └── test_flowguard.py          # Unit test suite
├── app.py                         # Python backend & PyWebView API bridge
├── build_exe.py                   # Automated PyInstaller build script
├── chart.umd.min.js               # Offline Chart.js bundle
├── icon.ico                       # Executable and window icon
├── index.html                     # Frontend single-page layout
├── logo.png                       # FlowGuard branding asset
├── script.js                      # Frontend application logic
├── style.css                      # Modern dark/light stylesheet
├── requirements.txt               # Production Python dependencies
├── requirements-dev.txt           # Build and development dependencies
├── .gitattributes                 # Cross-platform LF line ending normalization
├── .gitignore                     # Git ignore rules for builds, caches, and DBs
├── CONTRIBUTING.md                # Contribution guidelines
├── CODE_OF_CONDUCT.md             # Contributor Covenant Code of Conduct
├── SECURITY.md                    # Security policy and vulnerability reporting
└── LICENSE                        # GNU AGPL-3.0 License
```

---

## Data & Configuration Storage

FlowGuard stores all persistent user data in the Windows roaming profile:

```text
%APPDATA%\FlowGuard\flowguard.db
```

This ensures write stability across standard installs (`C:\Program Files`), maintains user isolation on multi-user systems, and survives application updates.

---

## Security & Privacy

- **Local-Only**: FlowGuard does **not** collect telemetry, track usage, or transmit your network activity to external servers. All metrics remain on your local machine.
- **Firewall Isolation**: Application blocking is performed natively by creating inbound and outbound rules in the Windows Defender Firewall.
- **Command Safety**: System commands are executed via parameterized arguments without shell interpolation to safeguard against command injection.

For more details or to report security issues, refer to [SECURITY.md](SECURITY.md).

---

## Contributing

We welcome pull requests, bug reports, and suggestions! Please read our [CONTRIBUTING.md](CONTRIBUTING.md) guide and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) before submitting changes.

---

## License

This project is licensed under the **GNU Affero General Public License v3.0 (AGPL-3.0)**. See the [LICENSE](LICENSE) file for the full text.
