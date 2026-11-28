# NEXUS 3.1.6 architecture

```text
Browser (single-file root index.html)
          │ same-origin HTTP + X-NEXUS-Token
          ▼
FastAPI application ───────────── SQLite database
          ▲
          │ authenticated local API
          ├── Chrome / Edge MV3 extension (optional)
          ├── OSV advisory service (optional internet lookup)
          ├── Scapy PCAP parser (optional local dependency)
          ├── Semgrep / Bandit / OSV-Scanner (optional local binaries)
          └── Ollama local model (optional)
```

The supported runtime serves the root `index.html` directly from FastAPI. This single-file frontend is the operational dashboard; the retained React/Vite source under `frontend/` is a development/reference implementation and is not required to launch the packaged application.

The browser extension independently checks committed navigation URLs through the local API and can show best-effort click warnings. It sends a periodic heartbeat while configured. The backend expires the connected status when the most recent heartbeat is older than 150 seconds.

The backend stores scan records, findings, events, feedback and proposals in SQLite. Local URL and source checks are deterministic rules; dependency advisories may use OSV over the internet; PCAP parsing is offline. Ollama and external scanner binaries are optional integrations.
