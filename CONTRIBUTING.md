# Contributing to FlowGuard

Thank you for your interest in contributing to FlowGuard! FlowGuard is an open-source project dedicated to providing a lightweight, modern network monitoring and firewall utility for Windows.

Contributions from the community are warmly welcomed. Please read these guidelines before getting started.

---

## Code of Conduct

By participating in this project, you agree to abide by our [Code of Conduct](CODE_OF_CONDUCT.md). Please treat all contributors and users with respect and kindness.

---

## How Can I Contribute?

### 1. Reporting Bugs
- Check the [issue tracker](https://github.com/your-username/FlowGuard/issues) to make sure the bug hasn't already been reported.
- If it hasn't, open a new issue using the [Bug Report template](.github/ISSUE_TEMPLATE/bug_report.md).
- Include clear reproduction steps, environment details (Windows version, Python version), and relevant error messages/screenshots.

### 2. Suggesting Enhancements
- Check if the feature has already been suggested or discussed.
- Open a new issue using the [Feature Request template](.github/ISSUE_TEMPLATE/feature_request.md).
- Clearly explain the problem you are trying to solve and how your proposal solves it.

### 3. Submitting Pull Requests
- Fork the repository and create a new feature branch from `main`.
- Follow the instructions below to set up your development environment.
- Keep PRs focused on a single change or fix.
- Ensure all automated tests pass before submitting.

---

## Development Setup

### Prerequisites
- **Windows 10 / 11** (required for Windows Defender Firewall API and `netsh` integration).
- **Python 3.8+** (recommended: 3.10, 3.11, or 3.12).
- **Administrator Privileges** (required to manage firewall rules and network inspection).

### Steps
1. **Fork and clone** your fork:
   ```bash
   git clone https://github.com/<your-username>/FlowGuard.git
   cd FlowGuard
   ```

2. **Create a virtual environment**:
   ```bash
   python -m venv .venv
   .venv\Scripts\activate
   ```

3. **Install development dependencies**:
   ```bash
   pip install -r requirements-dev.txt
   ```

4. **Run FlowGuard locally**:
   Make sure to run your terminal as an **Administrator**:
   ```bash
   python app.py
   ```

---

## Testing

Run unit tests locally before pushing:

```bash
# Using standard unittest
python -m unittest discover tests

# Or using pytest
pytest tests
```

Validate Python syntax without running the GUI:
```bash
python -m py_compile app.py build_exe.py
```

---

## Building the Executable

To test building the standalone executable:

```bash
python build_exe.py
```

The resulting binary will be located at `dist/FlowGuard.exe`. Run it to verify packaging, icons, and UAC elevation.

---

## Coding Standards

- **Python**: Follow PEP 8 guidelines. Write clean, readable code with docstrings for non-trivial logic.
- **Frontend**: Keep JavaScript modular and avoid unnecessary heavy frameworks. Keep styles responsive and respect the user's theme preferences.
- **Commits**: Write descriptive, concise commit messages (e.g. `feat: add ping latency timeout configuration`, `fix: handle missing interface counters`).
- **Security**: Never introduce unescaped shell execution (`subprocess.run(shell=True)`). Always sanitize inputs that touch OS commands or firewall rules.

---

## License

By contributing to FlowGuard, you agree that your contributions will be licensed under the project's [GNU Affero General Public License v3.0 (AGPL-3.0)](LICENSE).
