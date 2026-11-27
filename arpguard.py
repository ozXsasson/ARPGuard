#!/usr/bin/env python3
"""
ARPGuard - real-time ARP spoofing / poisoning detector.

Live mode   : sudo python3 arpguard.py -i eth0
Offline mode: python3 arpguard.py -r capture.pcap
"""
from __future__ import annotations

import argparse
import json
import logging
import signal
import sys
from datetime import datetime
from pathlib import Path

from detector import Alert, ArpDetector, ArpEvent, DetectorConfig, Severity

logging.getLogger("scapy.runtime").setLevel(logging.ERROR)

COLORS = {
    Severity.INFO: "\033[36m",
    Severity.WARNING: "\033[33m",
    Severity.CRITICAL: "\033[1;31m",
}
RESET = "\033[0m"
BANNER = r"""
    _    ____  ____   ____                     _
   / \  |  _ \|  _ \ / ___|_   _  __ _ _ __ __| |
  / _ \ | |_) | |_) | |  _| | | |/ _` | '__/ _` |
 / ___ \|  _ <|  __/| |_| | |_| | (_| | | | (_| |
/_/   \_\_| \_\_|    \____|\__,_|\__,_|_|  \__,_|
      ARP spoofing detector  |  MITRE T1557.002
"""


class AlertSink:
    """Prints alerts to the console and appends them to a JSONL log."""

    def __init__(self, log_path: Path | None, use_color: bool) -> None:
        self.log_file = open(log_path, "a", encoding="utf-8") if log_path else None
        self.use_color = use_color
        self.counts = {s: 0 for s in Severity}

    def emit(self, alert: Alert) -> None:
        self.counts[alert.severity] += 1
        ts = datetime.fromtimestamp(alert.timestamp).strftime("%Y-%m-%d %H:%M:%S")
        label = f"[{alert.severity.value.upper():8}] {alert.rule_id} {alert.rule}"
        if self.use_color:
            label = f"{COLORS[alert.severity]}{label}{RESET}"
        print(f"{ts} {label} - {alert.message}", flush=True)
        if self.log_file:
            self.log_file.write(json.dumps(alert.to_dict()) + "\n")
            self.log_file.flush()

    def close(self) -> None:
        if self.log_file:
            self.log_file.close()


def packet_to_event(pkt) -> ArpEvent | None:
    from scapy.layers.l2 import ARP, Ether

    if not pkt.haslayer(ARP):
        return None
    arp = pkt[ARP]
    return ArpEvent(
        op=int(arp.op),
        src_ip=arp.psrc,
        src_mac=arp.hwsrc,
        dst_ip=arp.pdst,
        dst_mac=arp.hwdst,
        eth_src=pkt[Ether].src if pkt.haslayer(Ether) else None,
        timestamp=float(pkt.time),
    )


def load_baseline(path: Path | None) -> dict[str, str]:
    if not path:
        return {}
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    print(f"[*] Loaded {len(data)} trusted IP->MAC bindings from {path}")
    return data


def detect_gateway(iface: str | None) -> tuple[str | None, str | None]:
    """Return (gateway_ip, gateway_mac) using the system routing table."""
    from scapy.all import conf, getmacbyip

    try:
        gw_ip = conf.route.route("0.0.0.0", dev=iface)[2] if iface else conf.route.route("0.0.0.0")[2]
        if gw_ip in (None, "0.0.0.0"):
            return None, None
        return gw_ip, getmacbyip(gw_ip)
    except Exception:  # noqa: BLE001 - best effort only
        return None, None


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Detect ARP spoofing / cache poisoning (MITRE T1557.002).")
    src = p.add_mutually_exclusive_group()
    src.add_argument("-i", "--interface", help="Interface to sniff live (requires root)")
    src.add_argument("-r", "--read", type=Path, help="Analyze an existing pcap file")
    p.add_argument("-g", "--gateway", help="Gateway IP (auto-detected in live mode)")
    p.add_argument("-b", "--baseline", type=Path,
                   help="JSON file of trusted {ip: mac} bindings")
    p.add_argument("--save-baseline", type=Path,
                   help="Write the learned IP->MAC table to JSON on exit")
    p.add_argument("-l", "--log", type=Path, default=None,
                   help="Append alerts as JSON lines (SIEM-friendly)")
    p.add_argument("--flood-threshold", type=int, default=5)
    p.add_argument("--flood-window", type=float, default=10.0)
    p.add_argument("--multi-ip-threshold", type=int, default=3)
    p.add_argument("--cooldown", type=float, default=30.0,
                   help="Seconds to suppress duplicate alerts")
    p.add_argument("--no-color", action="store_true")
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    print(BANNER)

    trusted = load_baseline(args.baseline)
    gateway_ip = args.gateway
    if not args.read:
        auto_ip, auto_mac = detect_gateway(args.interface)
        gateway_ip = gateway_ip or auto_ip
        if gateway_ip and auto_mac and gateway_ip not in trusted:
            trusted[gateway_ip] = auto_mac
            print(f"[*] Gateway {gateway_ip} pinned to {auto_mac}")

    config = DetectorConfig(
        gateway_ip=gateway_ip,
        multi_ip_threshold=args.multi_ip_threshold,
        flood_threshold=args.flood_threshold,
        flood_window=args.flood_window,
        alert_cooldown=args.cooldown,
    )
    detector = ArpDetector(config, trusted)
    sink = AlertSink(args.log, use_color=not args.no_color and sys.stdout.isatty())

    def handle(pkt) -> None:
        event = packet_to_event(pkt)
        if event:
            for alert in detector.process(event):
                sink.emit(alert)

    try:
        if args.read:
            from scapy.all import PcapReader  # loads all layer bindings

            print(f"[*] Analyzing {args.read} ...")
            with PcapReader(str(args.read)) as reader:
                for pkt in reader:
                    handle(pkt)
        else:
            from scapy.all import sniff

            print(f"[*] Monitoring ARP traffic on {args.interface or 'default interface'}"
                  " - Ctrl+C to stop")
            signal.signal(signal.SIGTERM, lambda *_: (_ for _ in ()).throw(KeyboardInterrupt))
            sniff(filter="arp", prn=handle, store=False, iface=args.interface)
    except KeyboardInterrupt:
        pass
    except PermissionError:
        print("[!] Live capture needs root: run with sudo", file=sys.stderr)
        return 2
    finally:
        sink.close()

    if args.save_baseline:
        args.save_baseline.write_text(json.dumps(detector.learned_table(), indent=2))
        print(f"[*] Saved {len(detector.bindings)} bindings to {args.save_baseline}")

    c = sink.counts
    print(f"\n[*] Done: {detector.stats['packets']} ARP packets, "
          f"{c[Severity.CRITICAL]} critical, {c[Severity.WARNING]} warning alerts")
    return 1 if c[Severity.CRITICAL] or c[Severity.WARNING] else 0


if __name__ == "__main__":
    sys.exit(main())
