# NEXUS workspace verification matrix — 3.1.6

| Workspace | Data/action | Backend path | Current boundary |
|---|---|---|---|
| Command Center | Database-backed metrics, recent events, severity distribution, connection state | `/api/dashboard`, `/api/events` | No synthetic telemetry; threat-surface graphic is illustrative |
| URL Scanner | Explainable URL heuristic analysis and history | `/api/urls/analyze`, `/api/urls/history` | No external reputation service |
| Browser Protection | Configurable extension API URL, heartbeat, URL scan and warnings | `/api/browser`, `/api/browser/heartbeat`, `/api/browser/scan` | Optional Chromium extension; warnings are best-effort, not guaranteed blocking |
| Vulnerability Scanner | Built-in source rules; optional Semgrep/Bandit; fallback when absent | `/api/scans/code`, `/api/tools/scan` | Source is never executed; fallback rules are not equivalent to external engines |
| Dependency Security | Supported pinned Python/npm manifest lookup | `/api/dependencies/scan` | OSV internet lookup; supported formats only |
| Network Intelligence | Classic Ethernet PCAP native fallback; Scapy for PCAPNG/other supported types | `/api/network/pcap` | Offline only; no live capture or full IDS |
| AI Investigator | Optional local Ollama with model detection and evidence-focused fallback | `/api/investigator`, `/api/integrations/status` | Fallback is deterministic, not a language model |
| Self-Evolution | Feedback and human review | `/api/feedback`, `/api/evolution` | No automatic code/rule mutation |
| Security Events | Stored event ledger | `/api/events` | Local database records |
| Threat Intelligence | Filterable flagged URL records | `/api/threats` | Local heuristic findings, not a global threat feed |
| Code Findings | Source scan findings | `/api/findings` | Detection depends on configured static rules |
| Detection Rules | Read-only rule catalogue and remediation | `/api/rules` | Changes require human review |
| Risk Assessment | Live database metrics, severity distribution and high-risk URL records | `/api/dashboard`, `/api/events`, `/api/urls/history` | Not a probability or CVSS score |
| Reports | JSON/PDF export | `/api/reports/json`, `/api/reports/pdf` | Local database records only |
| System Diagnostics | API, pairing, Ollama/model, PCAP and scanner status | `/api/health`, `/api/dashboard`, `/api/integrations/status` | External services may be unavailable |
| Settings | API URL, pairing token and connection test | `/api/health`, `/api/dashboard`, `/api/settings` | Token stored in browser local storage |

Automated regression tests verify route behavior and deterministic fallbacks. A rendered workspace is not proof of detection accuracy or target-machine compatibility.
