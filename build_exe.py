import argparse
import hashlib
import os
import pathlib
import re
import shutil
import subprocess
import sys

BASE_DIR = pathlib.Path(__file__).resolve().parent
REQUIRED_ASSETS = ["index.html", "style.css", "script.js", "chart.umd.min.js"]
OPTIONAL_ASSETS = ["icon.ico"]
PINNED_PYINSTALLER = "pyinstaller==6.10.0"


def _rel_log_path(path):
    """Return a repo-relative path or basename so logs omit local directories."""
    p = pathlib.Path(path)
    try:
        rel = p.resolve().relative_to(BASE_DIR)
        rel_str = rel.as_posix()
        return "." if rel_str == "." else rel_str
    except (ValueError, OSError):
        return p.name or str(p)


def _format_command_for_log(command, sep):
    """Format a command list with sanitized relative or basename paths."""
    sanitized = []
    for idx, arg in enumerate(command):
        text = str(arg)
        if idx == 0 and text == sys.executable:
            sanitized.append(pathlib.Path(text).name)
            continue
        if idx > 0 and command[idx - 1] == "--add-data" and sep in text:
            src, dst = text.split(sep, 1)
            sanitized.append(f"{_rel_log_path(src)}{sep}{dst}")
            continue
        if os.path.isabs(text):
            sanitized.append(_rel_log_path(text))
        else:
            sanitized.append(text)
    return " ".join(sanitized)


def check_assets():
    missing = []
    for asset in REQUIRED_ASSETS:
        if not (BASE_DIR / asset).is_file():
            missing.append(asset)
    if missing:
        print(f"Missing required assets: {', '.join(missing)}")
        print("Build aborted.")
        return False
    for asset in OPTIONAL_ASSETS:
        if not (BASE_DIR / asset).is_file():
            print(f"Warning: optional asset missing: {asset} (will skip icon)")
    return True


def ensure_pyinstaller(auto_install=False):
    try:
        import PyInstaller  # noqa: F401
        return True
    except ImportError:
        if not auto_install:
            print("Error: PyInstaller is not installed.")
            print("Install pinned dev dependencies with: pip install -r requirements-dev.txt")
            print("Or pass --auto-install to install PyInstaller automatically.")
            return False
        print(f"PyInstaller not found. Installing {PINNED_PYINSTALLER}...")
        try:
            subprocess.run(
                [sys.executable, "-m", "pip", "install", PINNED_PYINSTALLER],
                check=True,
            )
            return True
        except subprocess.CalledProcessError as e:
            print(f"Failed to install PyInstaller: {e}")
            return False


def _find_signtool():
    configured = os.environ.get("FLOWGUARD_SIGNTOOL", "").strip()
    if configured:
        return configured if pathlib.Path(configured).is_file() else None
    on_path = shutil.which("signtool")
    if on_path:
        return on_path
    kits_root = (
        pathlib.Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"))
        / "Windows Kits"
        / "10"
        / "bin"
    )
    if kits_root.is_dir():
        candidates = sorted(kits_root.glob("*/x64/signtool.exe"), reverse=True)
        if candidates:
            return str(candidates[0])
    return None


def _sign_binary(binary_path):
    cert = os.environ.get("FLOWGUARD_SIGN_CERT", "").strip()
    if not cert:
        print("Skipping Authenticode signing (FLOWGUARD_SIGN_CERT not configured).")
        return True

    if sys.platform != "win32":
        print("Error: Authenticode signing is only supported on Windows.")
        return False

    signtool = _find_signtool()
    if not signtool:
        print("Error: signtool.exe not found. Set FLOWGUARD_SIGNTOOL or install Windows SDK.")
        return False

    cmd = [signtool, "sign", "/fd", "SHA256"]
    timestamp_url = os.environ.get("FLOWGUARD_TIMESTAMP_URL", "").strip()
    if timestamp_url:
        cmd.extend(["/tr", timestamp_url, "/td", "SHA256"])

    cert_path = pathlib.Path(cert)
    if cert_path.is_file():
        cmd.extend(["/f", str(cert_path)])
        password = os.environ.get("FLOWGUARD_SIGN_PASSWORD", "")
        if password:
            cmd.extend(["/p", password])
    elif re.fullmatch(r"[0-9a-fA-F]{40}", cert):
        cmd.extend(["/sha1", cert])
    else:
        print(
            "Error: FLOWGUARD_SIGN_CERT must be an existing certificate file "
            "or a 40-char SHA-1 thumbprint."
        )
        return False

    cmd.append(str(binary_path))
    print(f"Signing {_rel_log_path(binary_path)} with Authenticode...")
    try:
        subprocess.run(cmd, check=True)
        return True
    except subprocess.CalledProcessError as e:
        print(f"Authenticode signing failed (exit code {e.returncode}).")
        return False


def _write_sha256(binary_path):
    digest = hashlib.sha256()
    with open(binary_path, "rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    hex_digest = digest.hexdigest()
    checksum_path = pathlib.Path(f"{binary_path}.sha256")
    checksum_path.write_text(f"{hex_digest}  {binary_path.name}\n", encoding="utf-8")
    return checksum_path, hex_digest


def build(onedir=False, as_invoker=False, auto_install=False):
    print("Starting build process for FlowGuard...")

    if not check_assets():
        sys.exit(1)

    if not ensure_pyinstaller(auto_install=auto_install):
        sys.exit(1)

    is_windows = sys.platform == "win32"
    sep = ";" if is_windows else ":"
    dist_dir = BASE_DIR / "dist"
    work_dir = BASE_DIR / "build"

    command = [
        sys.executable, "-m", "PyInstaller",
        "--noconsole",
        "--noupx",
        "--name", "FlowGuard",
        "--clean",
        "--noconfirm",
        "--distpath", str(dist_dir),
        "--workpath", str(work_dir),
        "--specpath", str(BASE_DIR),
    ]

    if not onedir:
        command.append("--onefile")

    # --uac-admin only meaningful on Windows
    if is_windows:
        if not as_invoker:
            command.append("--uac-admin")
        command.extend(["--hidden-import", "win32evtlog", "--hidden-import", "win32event"])

    # Icon only if present and on Windows (PyInstaller needs .ico)
    icon_path = BASE_DIR / "icon.ico"
    if is_windows and icon_path.is_file():
        command.extend(["--icon", str(icon_path)])
    else:
        print("Skipping --icon (icon.ico not found or non-windows platform)")

    # Collect data files
    for asset in REQUIRED_ASSETS + OPTIONAL_ASSETS:
        asset_path = BASE_DIR / asset
        if asset_path.is_file():
            command.extend(["--add-data", f"{asset_path}{sep}."])

    command.append(str(BASE_DIR / "app.py"))

    print(f"Executing: {_format_command_for_log(command, sep)}")

    try:
        subprocess.run(command, check=True)
    except subprocess.CalledProcessError as e:
        print(f"\nBuild failed: {e}")
        sys.exit(1)
    except FileNotFoundError as e:
        print(f"\nBuild failed - file not found: {e}")
        sys.exit(1)

    binary_name = "FlowGuard.exe" if is_windows else "FlowGuard"
    dist_path = (dist_dir / "FlowGuard" / binary_name) if onedir else (dist_dir / binary_name)

    if dist_path.is_file():
        if not _sign_binary(dist_path):
            sys.exit(1)
        checksum_path, hex_digest = _write_sha256(dist_path)
        print(f"\nBuild successful! Executable: {_rel_log_path(dist_path)}")
        print(f"SHA-256 ({dist_path.name}): {hex_digest}")
        print(f"Checksum file: {_rel_log_path(checksum_path)}")
    else:
        print(f"\nBuild finished! Expected output path: {_rel_log_path(dist_path)}")


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description="Build FlowGuard Windows executable with PyInstaller.")
    parser.add_argument(
        "--onedir",
        action="store_true",
        help="Build directory bundle instead of a single-file executable (avoids %%TEMP%% _MEI extraction).",
    )
    parser.add_argument(
        "--as-invoker",
        action="store_true",
        help="Build without --uac-admin manifest elevation (runs at caller privilege level).",
    )
    parser.add_argument(
        "--auto-install",
        action="store_true",
        help="Automatically pip install pinned PyInstaller if missing.",
    )
    return parser.parse_args(argv)


if __name__ == "__main__":
    args = parse_args()
    build(onedir=args.onedir, as_invoker=args.as_invoker, auto_install=args.auto_install)
