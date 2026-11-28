# NEXUS 3.0 project inventory

This inventory describes the contents of the self-hosted release archive.

| Folder / file | Contents |
|---|---|
| `index.html` | Full standalone frontend |
| `backend/app/` | API, URL/source analysis, integration modules, SQLite persistence |
| `backend/migrations/` | Alembic migration scaffolding |
| `frontend/src/` | React frontend, styles and motion graphics source |
| `extension/` | Chromium extension manifest, background/content scripts, popup and options UI |
| `tests/` | Unit and API integration tests |
| `data-pack/safe-url-corpus/` | 60 synthetic URL examples under reserved `.example` domains |
| `data-pack/source-code-labs/` | 12 synthetic source-code pattern examples |
| `data-pack/dependency-manifests/` | Sample requirements, package.json and package-lock.json manifests |
| `NEXUS-SINGLE-FILE/` | Standalone UI copy |
| `NEXUS-PORTABLE-DEMO/` | Static presentation demo |
| `docs/` | API, architecture, privacy, feature and troubleshooting documentation |
| `INSTALL_WINDOWS.bat` | One-time environment setup |
| `START_NEXUS.bat` | Start local service and open dashboard |
| `BACKUP_DATA.bat` / `RESTORE_DATA.bat` | SQLite backup and restore helpers |
| `RUN_TESTS.bat` / `CHECK_NEXUS.bat` | Local validation and diagnostics |

The live SQLite database and generated pairing token are intentionally created on the user's machine at first run. They are not distributed in the archive so that each installation starts with its own private token and empty user data.
