# NEXUS 3.0 — Next Steps

1. On Windows, install Python 3.10+ and Node.js 20+ for the full live application. VS Code is not required.
2. Run `cmd /c INSTALL_WINDOWS.bat`, then `cmd /c START_NEXUS.bat`.
3. Run `cd frontend; npm run build` and fix any build errors reported by the target machine.
4. Test all pages, API actions, reports and upload flows with the local backend.
5. Install and test optional Semgrep, Bandit and OSV-Scanner tools if those features are needed.
6. Test OSV lookup with internet access and PCAP analysis with an authorized sample capture.
7. Load the extension in Chrome/Edge and test pairing and warning behavior.
8. Use `OPEN_PORTABLE_PRESENTATION.bat` on computers where runtime installation is not possible; that mode is a demo only.
9. Do not claim 100% completion until the remaining items in `docs/IMPLEMENTATION_STATUS.md` are verified.
