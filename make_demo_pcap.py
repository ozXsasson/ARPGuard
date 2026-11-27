#!/usr/bin/env python3
"""
Generate demo_attack.pcap: normal LAN ARP traffic followed by a simulated
ARP poisoning (MITM) attack, so ARPGuard can be tested without root.

    python3 make_demo_pcap.py && python3 arpguard.py -r demo_attack.pcap -g 192.168.1.1
"""
from scapy.layers.l2 import ARP, Ether
from scapy.utils import wrpcap

GATEWAY = ("192.168.1.1", "aa:bb:cc:00:00:01")
VICTIM = ("192.168.1.20", "aa:bb:cc:00:00:20")
LAPTOP = ("192.168.1.30", "aa:bb:cc:00:00:30")
ATTACKER = ("192.168.1.66", "de:ad:be:ef:00:66")
BCAST = "ff:ff:ff:ff:ff:ff"


def request(src, dst_ip, t):
    p = Ether(src=src[1], dst=BCAST) / ARP(op=1, psrc=src[0], hwsrc=src[1], pdst=dst_ip)
    p.time = t
    return p


def reply(src, dst, t, claim_ip=None, eth_src=None):
    p = Ether(src=eth_src or src[1], dst=dst[1]) / ARP(
        op=2, psrc=claim_ip or src[0], hwsrc=src[1], pdst=dst[0], hwdst=dst[1])
    p.time = t
    return p


def build(start: float = 1_764_000_000.0) -> list:
    t, pkts = start, []
    # --- Phase 1: normal traffic (solicited request/reply pairs)
    for host in (VICTIM, LAPTOP, ATTACKER):
        pkts.append(request(host, GATEWAY[0], t)); t += 0.1
        pkts.append(reply(GATEWAY, host, t)); t += 1.0
    pkts.append(request(VICTIM, LAPTOP[0], t)); t += 0.1
    pkts.append(reply(LAPTOP, VICTIM, t)); t += 5.0

    # --- Phase 2: attacker poisons victim <-> gateway (arpspoof style)
    for _ in range(8):
        pkts.append(reply(ATTACKER, VICTIM, t, claim_ip=GATEWAY[0])); t += 0.05
        pkts.append(reply(ATTACKER, GATEWAY, t, claim_ip=VICTIM[0])); t += 1.0

    # --- Phase 3: sloppy spoofer with mismatched Ethernet header
    pkts.append(reply(LAPTOP, VICTIM, t, eth_src=ATTACKER[1]))
    return pkts


if __name__ == "__main__":
    packets = build()
    wrpcap("demo_attack.pcap", packets)
    print(f"Wrote {len(packets)} packets to demo_attack.pcap")
