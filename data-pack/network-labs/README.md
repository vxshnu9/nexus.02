# NEXUS synthetic network analysis lab

`synthetic-enterprise-traffic.pcap` is a generated, benign test capture using documentation/private IP ranges only. It contains ordinary synthetic TCP/UDP flows, DNS-shaped queries, common service ports, and a deliberately generated TCP SYN burst so the PCAP workspace has something to report.

## Run the lab

1. Start NEXUS with `START_NEXUS.bat`.
2. Open **Network Intelligence**.
3. Select `synthetic-enterprise-traffic.pcap` from this folder.
4. Choose **Analyze capture**.
5. Review packet counts, protocols, top ports, and heuristic findings.

The capture is synthetic training data, not evidence of a real incident. The parser is offline and does not monitor live traffic. The installer includes Scapy through `backend/requirements.txt`.
