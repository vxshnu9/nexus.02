# NEXUS 3.1.6 — Enterprise Operations Edition

**One extracted folder. One local server. One `index.html` frontend.** NEXUS runs on your Windows computer and can be opened by other devices on the same trusted Wi-Fi/LAN. No GitHub, Render, Vercel, cloud account, VS Code, Node.js, or separate frontend server is required.

## Quick start (Windows)

1. Extract the ZIP to a writable folder such as `C:\NEXUS`.
2. Install Python 3.10 or newer once. Enable the Python Launcher (`py`) during setup.
3. Double-click `INSTALL_WINDOWS.bat`. It creates a private virtual environment and installs the Python packages listed in `backend/requirements.txt`. Internet is required for this first-time package download.
4. Double-click `START_NEXUS.bat`.
5. Open `http://127.0.0.1:8000` (the script opens it automatically).
6. In NEXUS Settings, enter the fresh pairing token printed in the black server window. The token is generated locally for each installation and is not bundled in the ZIP.

After initial installation, normal use is local. Keep the server window open while using NEXUS. `index.html` is the complete single-file UI; FastAPI serves it and provides the API from the same process.

## Open NEXUS from another computer

1. Connect both devices to the same trusted private Wi-Fi/LAN.
2. Run `SHOW_NETWORK_ADDRESS.bat` on the host and note its active adapter's IPv4 address.
3. On the second device, open `http://HOST-IP:8000`.
4. Enter the pairing token printed by the host server in NEXUS Settings.
5. If Windows Firewall asks, allow Python on **Private networks only**.

The host computer must remain powered on and the server must remain running. This is local-network access, not public internet hosting. Do not port-forward the service or expose it to untrusted networks.

## Included project contents

- `index.html` — complete self-contained HTML/CSS/JavaScript frontend.
- `backend/` — FastAPI application, defensive URL/source analysis, integration helpers, SQLite access and migration scaffolding.
- `database/` — local database directory; the database is created on first startup and is not pre-populated with fake user activity.
- `extension/` — optional Chromium extension source (manual browser installation; not required for the dashboard).
- `frontend/` — retained React/TypeScript source and design assets from the original project.
- `NEXUS-SINGLE-FILE/` and `NEXUS-PORTABLE-DEMO/` — standalone interface copies / presentation demo.
- `data-pack/` — synthetic URL training records, 12 source-code scanning labs, sample Python/npm dependency manifests, and a 46,000-packet synthetic PCAP lab capture.
- `tests/` — unit tests plus API integration tests using temporary databases.
- `docs/` — API reference, feature catalog, architecture, privacy/data handling, troubleshooting and validation scope.
- `BACKUP_DATA.bat`, `RESTORE_DATA.bat`, `RUN_TESTS.bat`, `CHECK_NEXUS.bat`, `SHOW_NETWORK_ADDRESS.bat` — data and support utilities.

## 3.1.6 operations and interaction upgrade

- Adds browser security response headers and disables the unused public API schema/docs endpoints.
- Restricts Chromium extension CORS origins to the standard 32-character extension-ID shape.
- Normalizes uploaded filenames across Windows/POSIX path separators, rejects non-UTF-8 source uploads, and caps built-in source scans at 30 files (1 MB each).
- Keeps uploaded source analysis non-executing.

## 3.1.6 interface and dashboard upgrade

The dashboard uses a restrained Obsidian / mineral-green enterprise SOC design rather than a neon gaming aesthetic. URL scan results show the risk score, evidence, confidence, classification and recommended action. Settings includes a separate connection test for server reachability and pairing-token validation. The threat-surface illustration is explicitly labeled as non-live, and dashboard labels avoid claiming that NEXUS blocks threats it has only recorded.

## Included security workspaces

Command Center, URL Scanner, Browser Protection, Vulnerability Scanner, Dependency Security, Network Intelligence, AI Investigator, Self-Evolution, Security Events, Threat Intelligence, Code Findings, Detection Rules, Risk Assessment, Reports, System Diagnostics and Settings.

## Data and integration boundaries

- Scan records and events are saved to `database/nexus.sqlite3` after the first scan.
- A fresh install intentionally starts with an empty database. Synthetic practice inputs are supplied in `data-pack/`; they are not inserted as fake dashboard activity.
- URL classification uses explainable local heuristics. It is not a verified malware verdict or global reputation lookup.
- Source uploads are analyzed as text and are never executed by the built-in scanner.
- Dependency advisory checks use the public OSV API and require internet when that feature is used.
- PCAP analysis is offline and limited to supported capture parsing; it is not live packet capture or a full IDS.
- Ollama is optional; the investigator provides a deterministic fallback when Ollama is unavailable.
- Optional Semgrep, Bandit and OSV-Scanner binaries are not bundled. Basic built-in features do not require them.
- Self-evolution stores feedback and review proposals; it does not modify detection code automatically.
- The browser extension is optional and must be loaded manually in Chrome/Edge. In its Options page, set the backend URL (localhost or the host PC LAN address) and paste the current NEXUS pairing token. It sends visited URLs to that configured backend for local heuristic analysis; review its broad HTTP/HTTPS host permissions before enabling.

## Back up your data

Run `BACKUP_DATA.bat` to create a timestamped copy in `backups/`. Stop NEXUS before running `RESTORE_DATA.bat`. Never delete `database/` or `backups/` if you need your saved scan history.

## Validation

Run `RUN_TESTS.bat` after installation. The included automated suite covers unit and API behavior with synthetic inputs and temporary test databases. It does not certify real-world detection accuracy, load capacity, extension behavior on every browser, or production security. See `docs/VALIDATION_SCOPE.md` for the exact scope and manual acceptance checklist.

## Security notice

The pairing token is a shared local access secret; keep it private. Use only on a trusted private network. This self-hosted starter is not hardened for public internet exposure or multiple untrusted users.


## 3.1.6 Investigator and scanner reliability

The Investigator now includes URL history, events, source findings, dependency and PCAP evidence. It checks Ollama/model availability and uses a longer configurable local inference timeout; the deterministic fallback prioritizes critical/high evidence and explains its limits. Semgrep/Bandit use clearly labelled built-in NEXUS rules if their optional binaries are missing. OSV-Scanner uses the OSV advisory API fallback for supported pinned manifests. These fallbacks are not equivalent to the full third-party engines. See `CHANGELOG-3.1.6.md`.


## 3.1.6 operations reliability and offline lab

- Risk Assessment is now data-backed and includes severity distribution and high-risk URL records.
- Semgrep/Bandit fallback and OSV-Scanner API fallback are clearly explained in the scanner workspace.
- Classic Ethernet PCAP files can be analyzed by the built-in standard-library parser; PCAPNG requires Scapy. A synthetic 46,000-packet capture is included under `data-pack/network-labs/`.
- The optional browser extension has a configurable backend URL. On a second computer, set it to the host PC address such as `http://192.168.1.10:8000` and use the same pairing token. Its dashboard shortcut opens the supported server page.
- Purposeful page/panel/button motion respects reduced-motion preferences.
