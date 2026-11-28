# Security notes

- The default Windows launcher binds to `0.0.0.0` to support trusted same-LAN access. This exposes the service on the host network interfaces; use only on a trusted private network, allow Python through Windows Firewall on Private networks only, and never port-forward or expose it to the public internet. For localhost-only use, run Uvicorn with `--host 127.0.0.1`.
- A random token is generated on first backend startup and stored in `backend/.nexus_token`. The release ZIP intentionally excludes this file so each installation creates a unique token. Treat the generated token as a secret; if it is exposed, stop NEXUS, remove `backend/.nexus_token`, and restart to generate a replacement.
- Browser URL history and code findings are stored in local SQLite. No remote account or telemetry is included.
- Uploaded files are size-limited to 1 MB per file in the starter scanner, decoded as UTF-8 where possible, and never executed.
- URL analysis is heuristic. A zero score does not prove a website is safe; a non-zero score does not prove it is malicious.
- The extension never reads password values, form contents, cookies, authentication tokens or full webpage HTML.
- AI requests are sent only to the configured local Ollama service. The fallback is deterministic and labeled.
- Evolution proposals do not change executable code or rules. Human approval is recorded but does not activate dynamic code.
- Use only on systems and source projects you own or have explicit permission to test.
