# Validation scope — NEXUS 3.1.6

Automated checks executed for this release: Python compilation; 38 pytest unit/API tests; Investigator evidence prioritization; integrated scanner fallback and upload limits; native parser of the 46,000-packet synthetic PCAP; dashboard JavaScript syntax; extension JavaScript syntax and manifest JSON; heartbeat freshness; API authentication; and ZIP/manifest/checksum integrity.

Manual target-machine acceptance still required:

1. Extract on a clean Windows account and run `INSTALL_WINDOWS.bat`.
2. Start NEXUS, pair with the generated token, and test all 16 workspaces.
3. Verify the Investigator with Ollama installed and without Ollama. Confirm the fallback is labeled as deterministic.
4. Run the supplied synthetic PCAP in Network Intelligence; test PCAPNG separately if Scapy is installed.
5. Test source scanner built-in fallback and optional Semgrep/Bandit/OSV-Scanner engines. Test live OSV with internet.
6. Test dependency manifests, TLS inspection, JSON/PDF reports, backup and restore.
7. Load the extension in Chrome and Edge. Configure its backend URL and pairing token; test heartbeat and popup dashboard navigation.
8. Verify LAN access only on a trusted private network.
9. Conduct performance and independent security assessment before any production deployment.

The React/Vite folder is retained development reference; supported runtime serves root `index.html` from FastAPI on port 8000. Automated tests do not certify detection accuracy, browser compatibility, load capacity or production security.
