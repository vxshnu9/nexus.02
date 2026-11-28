# NEXUS 3.1.6 automated test report

Date: 2026-11-28

## Executed in the build environment
- `python -m compileall -q backend/app tests` — PASS.
- `python -m pytest -q` — 38 passed.
- Investigator deterministic fallback prioritization, supplied evidence and fallback reason — PASS.
- Integrated Semgrep/Bandit fallback, OSV fallback, unsupported file handling and aggregate upload limits — PASS.
- Native classic Ethernet PCAP parser — PASS on 46,000-packet synthetic capture.
- `/api/network/pcap` multipart upload and event recording — PASS.
- `/api/integrations/status` capability response — PASS.
- Dashboard embedded JavaScript syntax — PASS.
- Extension JavaScript syntax and manifest JSON — PASS.
- Browser heartbeat freshness, authentication, security headers and report exports — PASS.

## Not executed / requires target machine or external service
- Windows clean-install/startup, firewall and LAN access.
- Chrome/Edge extension runtime and visual QA.
- Live OSV service response, optional external scanner binaries, PCAPNG/Scapy and Ollama inference.
- Performance/load testing and independent security assessment.

Automated passing tests do not certify detection accuracy, production readiness, browser compatibility or real-world protection.
