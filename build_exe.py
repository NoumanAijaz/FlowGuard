import subprocess
import os
import sys

def build():
    print("Starting build process for FlowGuard...")
    
    # Check if pyinstaller is installed
    try:
        import PyInstaller
    except ImportError:
        print("PyInstaller not found. Installing...")
        subprocess.run([sys.executable, "-m", "pip", "install", "pyinstaller"], check=True)

    # Base command
    # --onefile: single exe
    # --noconsole: no terminal window
    # --uac-admin: request admin privileges on start
    # --add-data: include frontend files
    # Note: on Windows, add-data uses ';' separator
    
    command = [
        sys.executable, "-m", "PyInstaller",
        "--noconsole",
        "--onefile",
        "--uac-admin",
        "--name", "FlowGuard",
        "--icon", "icon.ico",
        "--add-data", "index.html;.",
        "--add-data", "style.css;.",
        "--add-data", "script.js;.",
        "--add-data", "chart.umd.min.js;.",
        "--add-data", "icon.ico;.",
        "--add-data", "logo.png;.",
        "--clean",
        "app.py"
    ]

    print(f"Executing: {' '.join(command)}")
    
    try:
        subprocess.run(command, check=True)
        print("\nBuild successful! The executable is located in the 'dist' folder.")
    except subprocess.CalledProcessError as e:
        print(f"\nBuild failed: {e}")

if __name__ == "__main__":
    build()
