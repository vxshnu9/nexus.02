# NEXUS 3.1.5 changelog

- Fixed Investigator fallback so it includes the user's question, recent URL scans, events and source-code findings.
- Reduced optional Ollama connection wait from 45 seconds to 3 seconds; the local evidence engine responds when Ollama is unavailable.
- Investigator now displays a clear in-panel error if evidence retrieval or the API request fails.
- Semgrep and Bandit workspaces now fall back to NEXUS built-in source rules when their optional command-line binaries are absent. The UI and response identify the fallback engine honestly.
- OSV-Scanner workspace now falls back to the OSV advisory API for supported pinned dependency manifests when the optional OSV-Scanner binary is absent.
- Preserved the optional external scanners when installed.
- Synchronized the standalone single-file page with the supported root index page.
- Automated regression suite: 30 passed. Manual Windows, browser and external-service acceptance tests remain outstanding.
