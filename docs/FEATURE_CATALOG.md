# NEXUS 3.1.6 feature catalog

| Workspace | Included behavior | Important boundary |
|---|---|---|
| Command Center | Database-backed metrics, recent events, severity distribution, connection state | No fabricated time-series or live threat map |
| URL Scanner | Explainable URL pattern scoring, evidence, recommendations and history | Not a live reputation or malware verdict |
| Browser Protection | Chromium extension, recurring heartbeat and observed URL scan API | Optional manual install; warnings are best-effort |
| Vulnerability Scanner | Source text pattern checks | Uploaded source is never executed |
| Dependency Security | Parse supported pinned Python/npm manifests and query OSV | Internet required; not every ecosystem/lock format supported |
| Network Intelligence | Offline PCAP/PCAPNG summary and indicators | Not live packet capture or full IDS |
| AI Investigator | Optional local Ollama model and evidence-based deterministic fallback | Not a replacement for incident response expertise |
| Self-Evolution | Feedback, proposal creation and human review | No automatic code/rule mutation |
| Security Events | Searchable stored event ledger | Local database records only |
| Threat Intelligence | Filterable list of locally flagged URL indicators | Not a global threat feed |
| Code Findings | Filterable built-in source scan findings | Detection depends on local rule coverage |
| Detection Rules | Read-only rule catalogue and remediation guidance | Proposals require human review |
| Risk Assessment | Risk indicator counts and score explanations | Heuristic scores are not probabilities or CVSS |
| Reports | JSON and PDF exports | Reports cover records stored in this database |
| System Diagnostics | API health, pairing check and integration status | Optional tools may be unavailable |
| Settings | API URL, pairing token, connection test and integration status | Pairing token is a shared local access secret |

The interface includes a Ctrl+K command palette, table filters, visible-tab 30-second refresh, responsive layout and reduced-motion support. It does not bundle a commercial threat-intelligence feed, commercial scanner engines, a trained proprietary AI model or an exhaustive global vulnerability database.


## 3.1.6 reliability additions

- Ollama reachability/model checks and a question-aware local evidence fallback.
- Integrated scanner fallback behavior with explicit engine labels and bounded uploads.
- Native classic Ethernet PCAP parsing without Scapy, plus a synthetic 46,000-packet practice capture.
- Configurable browser-extension API URL for localhost or a trusted LAN host.
- Data-backed Risk Assessment and reduced-motion-aware interface transitions.
