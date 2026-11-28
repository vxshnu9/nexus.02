# NEXUS 3.1.6 changelog

## Investigator
- The Investigator now uses a configurable 45-second local Ollama generation timeout with a short connection timeout, rather than failing most first-run model loads after three seconds.
- The API checks whether Ollama is reachable and whether the configured model is installed; Settings and Diagnostics display the actual state.
- The local fallback now prioritizes high-risk URL indicators and critical/high source findings, includes dependency and PCAP evidence, gives next steps, and reports why Ollama was unavailable.
- The dashboard Investigator gathers URL history, events, code findings, dependency events and PCAP analysis events.

## Scan tools and network analysis
- Corrected scanner workspace instructions: Semgrep/Bandit have a built-in NEXUS rules fallback; OSV-Scanner has a direct OSV API fallback for supported pinned manifests.
- Added 1 MB per-file and 10 MB combined upload limits to integrated scanner uploads, and reject unsupported-only uploads clearly.
- OSV network failures now return a clear 502 response instead of an unhandled server error.
- Added a standard-library classic Ethernet PCAP parser fallback; PCAPNG and other link types still use Scapy.
- Added a 46,000-packet synthetic PCAP lab capture and instructions for testing Network Intelligence without real incident data.

## Dashboard and extension
- Risk Assessment now renders actual database metrics, event severity distribution and high-risk URL records.
- Added restrained page-entry, panel, chart, button and command interactions with reduced-motion support.
- Browser extension now allows a configurable backend URL, supports trusted-LAN host addresses, sends heartbeat/scan/feedback requests to that host, and opens the correct FastAPI dashboard URL (port 8000) rather than the old Vite port 5173.
- Updated Settings and Diagnostics to show actual Ollama and PCAP parser capability states.
- Synchronized `NEXUS-SINGLE-FILE/index.html` with the supported root UI.

## Verification
- Python compilation passed.
- Pytest: 38 passed.
- Embedded UI JavaScript and all extension JavaScript syntax checks passed.
- Extension manifest JSON parsed successfully.
- Synthetic PCAP parsed by the native fallback: 46,000 packets; expected SYN-burst indicator found.
- ZIP integrity, manifest and SHA-256 checks are regenerated for this release.

Manual Windows, Chrome/Edge visual acceptance, live OSV lookup, optional CLI scanners, PCAPNG/Scapy and real Ollama inference still require testing on the target computer.
