# ARPGuard

**Real-time ARP spoofing and cache poisoning detector for blue teams.**

ARPGuard watches ARP traffic on your LAN, live or from a pcap, and raises alerts when it sees Man-in-the-Middle patterns. Alerts go to the console and to a JSON Lines log that you can ship to a SIEM (Splunk, Elastic, Wazuh).

> I wrote this as the defensive counterpart to my [ARPSpoof](https://github.com/ozXsasson/ARPSpoof) tool: first I built the attack, then I built the detection for it.

![Python](https://img.shields.io/badge/python-3.9%2B-blue) ![Scapy](https://img.shields.io/badge/scapy-2.5%2B-green) ![MITRE](https://img.shields.io/badge/MITRE%20ATT%26CK-T1557.002-red) ![License](https://img.shields.io/badge/license-MIT-lightgrey)

---

## Detection rules

| ID | Rule | Severity | What it catches |
|----|------|----------|-----------------|
| ARP-001 | `MAC_CHANGED` | Warning (Critical if the IP is in your baseline) | A known IP is suddenly claimed by a different MAC |
| ARP-002 | `GATEWAY_SPOOF` | **Critical** | The default gateway's IP is claimed by an untrusted MAC (classic MITM) |
| ARP-003 | `MAC_MULTI_IP` | Warning | One MAC claims several IPs, typical of a host poisoning both sides |
| ARP-004 | `ETH_ARP_MISMATCH` | Warning | Ethernet source MAC ≠ ARP sender MAC (forged packets) |
| ARP-005 | `UNSOLICITED_FLOOD` | Warning | A burst of ARP replies that nobody requested (arpspoof / Ettercap behaviour) |

All alerts are tagged with **MITRE ATT&CK T1557.002 – ARP Cache Poisoning**.
Duplicate alerts are rate-limited with a configurable cooldown, so a running attack doesn't flood the analyst.
ARP probes (RFC 5227, sender `0.0.0.0`) are ignored to avoid false positives from DHCP clients.

## Quick start

```bash
git clone https://github.com/ozXsasson/ARPGuard
cd ARPGuard
pip install -r requirements.txt

# Try it without root: generate a pcap with a simulated attack and analyze it
python3 make_demo_pcap.py
python3 arpguard.py -r demo_attack.pcap -g 192.168.1.1
```

Example output:

```
[*] Analyzing demo_attack.pcap ...
2025-11-24 18:00:08 [CRITICAL] ARP-002 GATEWAY_SPOOF - Gateway 192.168.1.1 is now claimed by de:ad:be:ef:00:66 (expected aa:bb:cc:00:00:01) - likely Man-in-the-Middle
2025-11-24 18:00:08 [WARNING ] ARP-001 MAC_CHANGED - IP 192.168.1.20 changed MAC aa:bb:cc:00:00:20 -> de:ad:be:ef:00:66
2025-11-24 18:00:08 [WARNING ] ARP-003 MAC_MULTI_IP - MAC de:ad:be:ef:00:66 claims 3 IPs: 192.168.1.1, 192.168.1.20, 192.168.1.66
2025-11-24 18:00:10 [WARNING ] ARP-005 UNSOLICITED_FLOOD - de:ad:be:ef:00:66 sent 5 unsolicited ARP replies in 10s (poisoning pattern)
2025-11-24 18:00:16 [WARNING ] ARP-004 ETH_ARP_MISMATCH - Ethernet source de:ad:be:ef:00:66 sent ARP claiming sender MAC aa:bb:cc:00:00:30 for 192.168.1.30

[*] Done: 25 ARP packets, 1 critical, 4 warning alerts
```

## Live monitoring

```bash
# The gateway is auto-detected and its MAC is pinned as trusted at startup
sudo python3 arpguard.py -i eth0 -l alerts.jsonl
```

### Baseline workflow (recommended)

1. On a known-clean network, learn the IP→MAC table:
   `sudo python3 arpguard.py -i eth0 --save-baseline baseline.json` (let it run for a while, then Ctrl+C)
2. Review `baseline.json`, then monitor against it:
   `sudo python3 arpguard.py -i eth0 -b baseline.json -l alerts.jsonl`

Any change to a baselined binding is raised as **critical**.

## Options

| Flag | Description |
|------|-------------|
| `-i, --interface` | Interface to sniff live (requires root) |
| `-r, --read` | Analyze an existing pcap file |
| `-g, --gateway` | Gateway IP (auto-detected in live mode) |
| `-b, --baseline` | JSON file of trusted `{ip: mac}` bindings |
| `--save-baseline` | Write the learned IP→MAC table to JSON on exit |
| `-l, --log` | Append alerts as JSON Lines |
| `--flood-threshold` / `--flood-window` | Unsolicited replies per window (default 5 / 10s) |
| `--multi-ip-threshold` | Distinct IPs per MAC before alerting (default 3) |
| `--cooldown` | Seconds to suppress duplicate alerts (default 30) |

Exit code is `1` when alerts were raised and `0` when the capture is clean, so pcap analysis can run inside scripts and CI pipelines.

## SIEM integration

Each line in the log file is a JSON object:

```json
{"rule_id": "ARP-002", "rule": "GATEWAY_SPOOF", "severity": "critical",
 "message": "Gateway 192.168.1.1 is now claimed by de:ad:be:ef:00:66 ...",
 "ip": "192.168.1.1", "mac": "de:ad:be:ef:00:66", "expected_mac": "aa:bb:cc:00:00:01",
 "timestamp": 1764000008.4, "mitre": "T1557.002"}
```

Point a Filebeat / Wazuh / Splunk Universal Forwarder input at the file and index it as JSON.

## Architecture

```
arpguard.py        CLI: live sniffing (Scapy), pcap reading, console + JSONL output
detector.py        Detection engine: pure Python, no Scapy and no root needed
test_detector.py   Unit tests for every rule (pytest)
make_demo_pcap.py  Generates a pcap with normal traffic followed by a simulated MITM attack
```

Keeping the detection logic separate from packet capture means every rule can be unit-tested and reused, for example on Zeek logs.

```bash
pip install pytest && python3 -m pytest -v
```

## Responding to an alert

1. Find the attacking MAC in your switch's MAC table (`show mac address-table address <mac>`) to locate the physical port.
2. Isolate the port or host, and capture traffic for forensics.
3. Flush ARP caches on affected hosts (`ip neigh flush all` / `arp -d *`).
4. Long-term mitigations: **Dynamic ARP Inspection (DAI)** with DHCP snooping on managed switches, static ARP entries for critical servers and gateways, and 802.1X.

## Roadmap

- [ ] Slack / Telegram webhook notifications
- [ ] IPv6 NDP spoofing detection (T1557)
- [ ] Docker image
- [ ] Sigma rule for the JSON output

## Disclaimer

Use only on networks you own or are authorized to monitor.

## License

MIT © Oz Sasson
