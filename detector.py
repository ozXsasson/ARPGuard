"""
ARPGuard detection engine.

Pure-Python logic with no Scapy dependency, so every rule can be unit-tested
without root privileges or a live network interface.

Detection rules (MITRE ATT&CK T1557.002 - ARP Cache Poisoning):
    ARP-001  MAC_CHANGED         Known IP is suddenly claimed by a different MAC
    ARP-002  GATEWAY_SPOOF       The default gateway IP is claimed by an untrusted MAC
    ARP-003  MAC_MULTI_IP        One MAC address claims many different IPs
    ARP-004  ETH_ARP_MISMATCH    Ethernet source MAC != ARP sender MAC
    ARP-005  UNSOLICITED_FLOOD   Burst of ARP replies nobody asked for
"""
from __future__ import annotations

import time
from collections import defaultdict, deque
from dataclasses import asdict, dataclass, field
from enum import Enum

ARP_REQUEST = 1
ARP_REPLY = 2
MITRE_TECHNIQUE = "T1557.002"
IGNORED_IPS = {"0.0.0.0"}
IGNORED_MACS = {"00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"}


class Severity(str, Enum):
    INFO = "info"
    WARNING = "warning"
    CRITICAL = "critical"


@dataclass(frozen=True)
class ArpEvent:
    """Normalized view of a single ARP packet."""

    op: int
    src_ip: str
    src_mac: str
    dst_ip: str
    dst_mac: str = "00:00:00:00:00:00"
    eth_src: str | None = None
    timestamp: float = field(default_factory=time.time)


@dataclass
class Alert:
    rule_id: str
    rule: str
    severity: Severity
    message: str
    ip: str | None = None
    mac: str | None = None
    expected_mac: str | None = None
    timestamp: float = field(default_factory=time.time)
    mitre: str = MITRE_TECHNIQUE

    def to_dict(self) -> dict:
        data = asdict(self)
        data["severity"] = self.severity.value
        return data


@dataclass
class DetectorConfig:
    gateway_ip: str | None = None
    multi_ip_threshold: int = 3          # distinct IPs per MAC before alerting
    flood_threshold: int = 5             # unsolicited replies per window
    flood_window: float = 10.0           # seconds
    request_ttl: float = 5.0             # how long a request "solicits" a reply
    alert_cooldown: float = 30.0         # suppress duplicate alerts (seconds)


def normalize_mac(mac: str | None) -> str | None:
    return mac.lower().replace("-", ":") if mac else mac


class ArpDetector:
    """Stateful ARP spoofing detector. Feed it events, get alerts back."""

    def __init__(self, config: DetectorConfig | None = None,
                 trusted: dict[str, str] | None = None) -> None:
        self.config = config or DetectorConfig()
        self.trusted: dict[str, str] = {
            ip: normalize_mac(mac) for ip, mac in (trusted or {}).items()
        }
        self.bindings: dict[str, str] = dict(self.trusted)  # ip -> mac
        self.mac_to_ips: dict[str, set[str]] = defaultdict(set)
        self._pending_requests: dict[tuple[str, str], float] = {}
        self._unsolicited: dict[str, deque[float]] = defaultdict(deque)
        self._last_alert: dict[tuple, float] = {}
        self.stats = {"packets": 0, "alerts": 0}

    # ------------------------------------------------------------------ API
    def process(self, event: ArpEvent) -> list[Alert]:
        self.stats["packets"] += 1
        ev = ArpEvent(
            op=event.op,
            src_ip=event.src_ip,
            src_mac=normalize_mac(event.src_mac),
            dst_ip=event.dst_ip,
            dst_mac=normalize_mac(event.dst_mac),
            eth_src=normalize_mac(event.eth_src),
            timestamp=event.timestamp,
        )
        if ev.src_ip in IGNORED_IPS or ev.src_mac in IGNORED_MACS:
            return []  # ARP probes (RFC 5227) and junk

        alerts: list[Alert] = []
        alerts += self._check_eth_mismatch(ev)
        alerts += self._check_binding(ev)
        alerts += self._check_multi_ip(ev)
        alerts += self._check_unsolicited(ev)

        emitted = [a for a in alerts if self._should_emit(a)]
        self.stats["alerts"] += len(emitted)
        return emitted

    def learned_table(self) -> dict[str, str]:
        return dict(sorted(self.bindings.items()))

    # ---------------------------------------------------------------- rules
    def _check_eth_mismatch(self, ev: ArpEvent) -> list[Alert]:
        if ev.eth_src and ev.eth_src != ev.src_mac:
            return [Alert(
                "ARP-004", "ETH_ARP_MISMATCH", Severity.WARNING,
                f"Ethernet source {ev.eth_src} sent ARP claiming sender MAC "
                f"{ev.src_mac} for {ev.src_ip}",
                ip=ev.src_ip, mac=ev.eth_src, expected_mac=ev.src_mac,
                timestamp=ev.timestamp)]
        return []

    def _check_binding(self, ev: ArpEvent) -> list[Alert]:
        known = self.bindings.get(ev.src_ip)
        if known is None:
            self.bindings[ev.src_ip] = ev.src_mac
            return []
        if known == ev.src_mac:
            return []

        is_gateway = ev.src_ip == self.config.gateway_ip
        if is_gateway:
            return [Alert(
                "ARP-002", "GATEWAY_SPOOF", Severity.CRITICAL,
                f"Gateway {ev.src_ip} is now claimed by {ev.src_mac} "
                f"(expected {known}) - likely Man-in-the-Middle",
                ip=ev.src_ip, mac=ev.src_mac, expected_mac=known,
                timestamp=ev.timestamp)]
        severity = Severity.CRITICAL if ev.src_ip in self.trusted else Severity.WARNING
        return [Alert(
            "ARP-001", "MAC_CHANGED", severity,
            f"IP {ev.src_ip} changed MAC {known} -> {ev.src_mac}",
            ip=ev.src_ip, mac=ev.src_mac, expected_mac=known,
            timestamp=ev.timestamp)]

    def _check_multi_ip(self, ev: ArpEvent) -> list[Alert]:
        ips = self.mac_to_ips[ev.src_mac]
        ips.add(ev.src_ip)
        if len(ips) >= self.config.multi_ip_threshold:
            return [Alert(
                "ARP-003", "MAC_MULTI_IP", Severity.WARNING,
                f"MAC {ev.src_mac} claims {len(ips)} IPs: "
                f"{', '.join(sorted(ips))}",
                mac=ev.src_mac, timestamp=ev.timestamp)]
        return []

    def _check_unsolicited(self, ev: ArpEvent) -> list[Alert]:
        cfg, now = self.config, ev.timestamp
        # drop expired requests
        self._pending_requests = {
            k: t for k, t in self._pending_requests.items()
            if now - t <= cfg.request_ttl
        }
        if ev.op == ARP_REQUEST:
            # (who asked, who they asked about)
            self._pending_requests[(ev.src_ip, ev.dst_ip)] = now
            return []
        if ev.op != ARP_REPLY:
            return []
        if self._pending_requests.pop((ev.dst_ip, ev.src_ip), None) is not None:
            return []  # solicited reply

        window = self._unsolicited[ev.src_mac]
        window.append(now)
        while window and now - window[0] > cfg.flood_window:
            window.popleft()
        if len(window) >= cfg.flood_threshold:
            return [Alert(
                "ARP-005", "UNSOLICITED_FLOOD", Severity.WARNING,
                f"{ev.src_mac} sent {len(window)} unsolicited ARP replies "
                f"in {cfg.flood_window:.0f}s (poisoning pattern)",
                mac=ev.src_mac, timestamp=now)]
        return []

    # -------------------------------------------------------------- helpers
    def _should_emit(self, alert: Alert) -> bool:
        key = (alert.rule_id, alert.ip, alert.mac)
        last = self._last_alert.get(key)
        if last is not None and alert.timestamp - last < self.config.alert_cooldown:
            return False
        self._last_alert[key] = alert.timestamp
        return True
