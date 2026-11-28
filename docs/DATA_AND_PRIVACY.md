# Data, storage and privacy

## Where data is stored

- SQLite database: `database/nexus.sqlite3` (created on first startup).
- Pairing token: `backend/.nexus_token` (generated on first backend import; do not share it).
- Backups: `backups/` when you run `BACKUP_DATA.bat`.
- Reports: generated on demand and downloaded by the browser; the app does not silently upload them.

## What is stored

URL scan inputs/results, code scan filenames/findings, security events, user feedback, review proposals, and browser extension heartbeat metadata. Uploaded source files are analyzed as text and are not persisted as source contents by the built-in code scanner.

## Network behavior

The UI and API are served by the same local FastAPI process. The startup script binds to `0.0.0.0` so another device on the same LAN can reach it. Use only a trusted private network, keep Windows Firewall restricted to Private networks, and never port-forward 8000 to the public internet.

## External connections

- Dependency advisory lookup sends package names, versions and ecosystem names to the public OSV API when the dependency scan feature is used.
- Optional Ollama integration sends the supplied question/evidence to the configured local Ollama service.
- Optional third-party scanners run only if installed separately; they are not required for basic operation.
- No external URL reputation service is configured in this package.

## Backup and recovery

Close the NEXUS server before restoring a database. Run `BACKUP_DATA.bat` for a timestamped copy. `RESTORE_DATA.bat` first saves a pre-restore copy if a current database exists.


## Browser extension data flow (3.1.6)

When enabled and paired, the optional extension sends committed HTTP/HTTPS page URLs to the configured NEXUS backend for local heuristic analysis. URL records may include paths and query parameters and are stored in the host's local SQLite database. Do not pair the extension if you do not want visited URLs sent to that host. The extension does not read passwords, cookies, form values or full page HTML. Review the extension's broad HTTP/HTTPS host permissions before enabling it.
