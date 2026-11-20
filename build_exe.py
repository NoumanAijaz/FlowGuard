import subprocess
import os
import sys
import pathlib

REQUIRED_ASSETS = ["index.html", "style.css", "script.js", "chart.umd.min.js", "logo.png"]
OPTIONAL_ASSETS = ["icon.ico"]
PINNED_PYINSTALLER = "pyinstaller==6.10.0"


def check_assets():
    missing = []
    for asset in REQUIRED_ASSETS:
        if not os.path.isfile(asset):
            missing.append(asset)
    if missing:
        print(f"Missing required assets: {', '.join(missing)}")
        print("Build aborted.")
        return False
    for asset in OPTIONAL_ASSETS:
        if not os.path.isfile(asset):
            print(f"Warning: optional asset missing: {asset} (will skip icon)")
    return True


def ensure_pyinstaller():
    try:
        import PyInstaller  # noqa: F401
        return True
    except ImportError:
        print(f"PyInstaller not found. Installing {PINNED_PYINSTALLER}...")
        try:
            subprocess.run([sys.executable, "-m", "pip", "install", PINNED_PYINSTALLER], check=True)
            return True
        except subprocess.CalledProcessError as e:
            print(f"Failed to install PyInstaller: {e}")
            return False


def build():
    print("Starting build process for FlowGuard...")

    if not check_assets():
        sys.exit(1)

    if not ensure_pyinstaller():
        sys.exit(1)

    is_windows = sys.platform == "win32"
    sep = ";" if is_windows else ":"

    command = [
        sys.executable, "-m", "PyInstaller",
        "--noconsole",
        "--onefile",
        "--name", "FlowGuard",
        "--clean",
        "--noconfirm",
    ]

    # --uac-admin only meaningful on Windows
    if is_windows:
        command.append("--uac-admin")
        command.extend(["--hidden-import", "win32evtlog", "--hidden-import", "win32event"])

    # Icon only if present and on Windows (PyInstaller needs .ico)
    if is_windows and os.path.isfile("icon.ico"):
        command.extend(["--icon", "icon.ico"])
    else:
        print("Skipping --icon (icon.ico not found or non-windows platform)")

    # Collect data files
    for asset in REQUIRED_ASSETS + OPTIONAL_ASSETS:
        if os.path.isfile(asset):
            command.extend(["--add-data", f"{asset}{sep}."])

    command.append("app.py")

    # Avoid leaking full paths in CI logs? Keep but sanitize a bit
    print(f"Executing: {' '.join(command)}")

    try:
        subprocess.run(command, check=True)
        dist_path = pathlib.Path("dist") / ("FlowGuard.exe" if is_windows else "FlowGuard")
        print(f"\nBuild successful! Executable: {dist_path.resolve()}")
    except subprocess.CalledProcessError as e:
        print(f"\nBuild failed: {e}")
        sys.exit(1)
    except FileNotFoundError as e:
        print(f"\nBuild failed - file not found: {e}")
        sys.exit(1)


if __name__ == "__main__":
    build()
