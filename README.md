# FlowGuard

FlowGuard is a lightweight, modern network monitoring and firewall utility for Windows. It provides a real-time dashboard of network traffic, allows users to monitor active memory/network processes, block specific applications using the Windows Defender Firewall, manage general preferences (such as data refresh rates), and clean up temporary system files.

The application is built using a **Python** backend and a modern, responsive **HTML/CSS/JS** frontend powered by [PyWebView](https://pywebview.flowrl.com/).

---

## Features

- **Real-Time Network Dashboard**: Monitor current upload and download speeds, visualized in a live-updating line chart.
- **Per-App Traffic & Sorting**: See an approximate transfer rate for every network-active application and sort tables by clicking column headers.
- **Process Control**: Right-click any process to inspect its live connections (remote IPs/ports), open its file location, or end the task.
- **Application Firewall Control**: Block and unblock internet access for individual applications with a single toggle. Under the hood, this creates rules in Windows Defender Firewall.
- **Global Lockdown Mode**: Cut all internet traffic with one click; the state is restored correctly after restarts.
- **Usage Insights**: Daily totals for today / last 7 days / last 30 days, a 30-day history chart, CSV export, and optional daily data-cap alerts.
- **Speed Test & Ping**: Measure download throughput and check latency to any host.
- **Network Device Scanner**: ARP sweep of your local subnet showing connected devices.
- **System Optimizer**: Scan and clean temporary browser caches (Chrome, Edge, Firefox, system temp directories) and review memory usage per process.
- **Customizable Preferences**: Control dashboard polling and refresh rates, toggle toast notifications, choose light/dark theme, larger-text accessibility mode, and manage startup preferences.
- **No-Install Standalone Executable**: Can be packaged into a single standalone `.exe` that requests administrator privileges to manage firewall rules.

---

## Prerequisites

- **Windows OS** (required for Windows Defender Firewall API and `netsh` integration).
- **Python 3.8+**
- **Administrator Privileges** (required to create, modify, or delete Windows Firewall rules).

---

## Installation & Running from Source

1. **Clone the repository**:
   ```bash
   git clone <your-repository-url>
   cd FlowGuard
   ```

2. **Create a virtual environment (optional but recommended)**:
   ```bash
   python -m venv .venv
   .venv\Scripts\activate
   ```

3. **Install dependencies**:
   ```bash
   pip install -r requirements.txt
   ```

4. **Run the application**:
   Make sure to run the command prompt/terminal as an **Administrator** so the firewall management calls function correctly.
   ```bash
   python app.py
   ```

---

## Building the Standalone Executable

To compile FlowGuard into a standalone `.exe` file:

1. Install PyInstaller:
   ```bash
   pip install pyinstaller
   ```

2. Run the build script:
   ```bash
   python build_exe.py
   ```

The compiled executable will be located in the `dist/` folder as `FlowGuard.exe`. It is configured to automatically prompt for UAC Administrator permissions when launched.

---

## File Structure

- `app.py`: The Python backend containing the PyWebView API interface, network monitoring logic (`psutil`), SQLite logging, and Windows Defender Firewall helper functions.
- `index.html`: The HTML structure of the single-page application.
- `style.css`: Clean, dark-themed custom CSS styles (with light theme + accessibility modes).
- `script.js`: The frontend JavaScript logic (handles views, fetches stats, renders tables, and controls chart updates via Chart.js).
- `chart.umd.min.js`: Locally bundled Chart.js so charts work offline (CDN fallback included).
- `build_exe.py`: Script wrapper to automate compiling the application with PyInstaller.
- `icon.ico` / `logo.png`: Assets used for the application window icon and branding.

Data such as usage history is stored per-user in `%APPDATA%\FlowGuard\flowguard.db`; an existing database in the install folder is migrated there automatically on first run.

---

## License

This project is licensed under the **GNU Affero General Public License v3.0 (AGPL-3.0)**. See the [LICENSE](LICENSE) file for the full text.
