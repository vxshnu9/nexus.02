# Windows installation

See `README.md` for the complete setup and same-network access instructions.

Requirements: Windows 10/11 and Python 3.10+. Node.js and VS Code are not required for the self-hosted single-file edition.

1. Extract the ZIP.
2. Run `INSTALL_WINDOWS.bat` once (internet required to install Python packages).
3. Run `START_NEXUS.bat` each time you want to use NEXUS.
4. Visit `http://127.0.0.1:8000` and enter the pairing token printed in the server window in Settings.

For other devices on the same trusted LAN, use `http://HOST-PC-IP:8000` and enter the same token. The host PC must remain on and the server must remain running.
