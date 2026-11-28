# Troubleshooting

## `py` is not recognized
Install Python 3.10+ from the official Python distribution and enable the Python Launcher. Re-open the terminal after installation.

## Installation fails while installing packages
The first installation needs internet access to download Python packages. Check the connection, then run `INSTALL_WINDOWS.bat` again. Do not delete `database/` or `backups/` when troubleshooting if you need your scan history.

## Port 8000 is already in use
Close the other application using port 8000, then start NEXUS again. You can identify the process in Windows Task Manager or use `netstat -ano | findstr :8000` in Command Prompt.

## Browser says API disconnected
Keep the black server window open. Reload the page. Open Settings and paste the pairing token printed in that server window. Do not paste the token into a public chat or screenshot.

## Another device cannot connect
Confirm both devices are on the same trusted private Wi-Fi, use the host computer's IPv4 address from `SHOW_NETWORK_ADDRESS.bat`, and allow Python on Private networks only if Windows Firewall prompts. Do not enable Public-network access.

## Investigator returns a local fallback instead of Ollama
The local evidence fallback is expected when Ollama is not running or the configured model is missing. Open Settings to see whether Ollama is reachable and whether the configured model is installed. If needed, install/start Ollama locally, pull the configured model (`llama3.2:3b` by default), then refresh NEXUS. Local generation can take up to 45 seconds; set `NEXUS_OLLAMA_TIMEOUT` to change the timeout.

## Semgrep, Bandit or OSV-Scanner does not run
When optional binaries are missing, Semgrep/Bandit use the built-in NEXUS source rules and OSV-Scanner uses the OSV advisory API for supported pinned dependency manifests. The result identifies the actual engine. Bandit accepts Python source only; OSV-Scanner accepts `requirements.txt`, `package.json`, `package-lock.json` and `npm-shrinkwrap.json`. External scanner binaries are not bundled.

## PCAP or dependency scan does not run
Classic Ethernet `.pcap` files use the built-in standard-library parser. PCAPNG and additional supported link types need Scapy, which is installed by `INSTALL_WINDOWS.bat`. Dependency checks need internet to query OSV. The included `data-pack/network-labs/synthetic-enterprise-traffic.pcap` is a safe practice capture.

## Browser extension cannot connect
Open the extension's Options page. Set Backend URL to `http://127.0.0.1:8000` on the host computer or `http://HOST-PC-IP:8000` on another device, then paste the current token printed by `START_NEXUS.bat`. Ensure both devices are on a trusted private network and the Windows firewall permits Python on Private networks only.

## Database backup
Run `BACKUP_DATA.bat` regularly. Stop NEXUS before restoring a backup with `RESTORE_DATA.bat`.
