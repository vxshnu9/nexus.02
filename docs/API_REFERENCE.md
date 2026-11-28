# NEXUS API reference

Base URL: `http://127.0.0.1:8000`. Except `/api/health`, API routes require the `X-NEXUS-Token` header. The token is generated locally and printed by `START_NEXUS.bat`.

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/health` | Service health and version |
| GET | `/api/dashboard` | Counts and recent events |
| POST | `/api/urls/analyze` | Analyze and store a URL heuristic result |
| GET | `/api/urls/history` | URL scan history |
| GET | `/api/threats` | URL results with risk score >= 25 |
| POST | `/api/scans/code` | Upload source files for local static-pattern analysis |
| GET | `/api/scans` | URL and code scan index |
| GET | `/api/findings` | Stored source findings |
| GET | `/api/events` | Recent security events |
| POST | `/api/feedback` | Store user feedback and create a review proposal |
| GET | `/api/evolution` | Review proposals and feedback totals |
| POST | `/api/evolution/{id}/review` | Approve/reject a proposal (records review only) |
| POST | `/api/investigator` | Evidence explanation using local Ollama if available, otherwise deterministic fallback |
| GET | `/api/browser` | Extension heartbeat status |
| POST | `/api/browser/heartbeat` | Record extension heartbeat |
| POST | `/api/browser/scan` | URL analysis submitted by extension |
| GET | `/api/reports/json` | Export local scan/event data as JSON |
| GET | `/api/reports/pdf` | Download PDF report |
| GET | `/api/settings` | Local AI and privacy settings |
| GET | `/api/integrations/status` | External scanner availability, PCAP parser capability and Ollama/model reachability |
| POST | `/api/dependencies/scan` | Parse manifests and query OSV online |
| POST | `/api/network/pcap` | Offline classic Ethernet PCAP analysis (native fallback) or PCAPNG/additional types (Scapy) |
| POST | `/api/tools/scan?tool=semgrep\|bandit\|osv-scanner` | Run optional installed scanner against uploaded text files |
| GET | `/api/tls/{hostname}` | Inspect a DNS hostname's TLS certificate |
| GET | `/api/evolution/metrics` | Feedback/proposal counts; no accuracy claim |

Interactive API documentation endpoints (`/docs`, `/redoc`, `/openapi.json`) are disabled in the hardened local runtime. Authenticated calls require the pairing header.
