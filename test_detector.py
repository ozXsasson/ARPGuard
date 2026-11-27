"""Unit tests for the ARPGuard detection engine (no root / Scapy needed)."""
from detector import (ARP_REPLY, ARP_REQUEST, ArpDetector, ArpEvent,
                      DetectorConfig, Severity)

GW_IP, GW_MAC = "10.0.0.1", "aa:aa:aa:aa:aa:01"
VICTIM_IP, VICTIM_MAC = "10.0.0.20", "aa:aa:aa:aa:aa:20"
EVIL_MAC = "de:ad:be:ef:00:01"


def ev(op, src_ip, src_mac, dst_ip, t, eth_src=None):
    return ArpEvent(op=op, src_ip=src_ip, src_mac=src_mac, dst_ip=dst_ip,
                    eth_src=eth_src, timestamp=t)


def rules(alerts):
    return {a.rule for a in alerts}


def make(**kw):
    return ArpDetector(DetectorConfig(gateway_ip=GW_IP, **kw))


def test_normal_traffic_is_quiet():
    d = make()
    assert d.process(ev(ARP_REQUEST, VICTIM_IP, VICTIM_MAC, GW_IP, 0)) == []
    assert d.process(ev(ARP_REPLY, GW_IP, GW_MAC, VICTIM_IP, 0.1)) == []
    assert d.learned_table() == {GW_IP: GW_MAC, VICTIM_IP: VICTIM_MAC}


def test_gateway_spoof_is_critical():
    d = make()
    d.process(ev(ARP_REPLY, GW_IP, GW_MAC, VICTIM_IP, 0))
    alerts = d.process(ev(ARP_REPLY, GW_IP, EVIL_MAC, VICTIM_IP, 1))
    gw = [a for a in alerts if a.rule == "GATEWAY_SPOOF"]
    assert gw and gw[0].severity is Severity.CRITICAL
    assert gw[0].expected_mac == GW_MAC


def test_mac_change_on_host_is_warning():
    d = make()
    d.process(ev(ARP_REQUEST, VICTIM_IP, VICTIM_MAC, GW_IP, 0))
    alerts = d.process(ev(ARP_REQUEST, VICTIM_IP, EVIL_MAC, GW_IP, 1))
    assert [a.severity for a in alerts if a.rule == "MAC_CHANGED"] == [Severity.WARNING]


def test_trusted_baseline_violation_is_critical():
    d = ArpDetector(DetectorConfig(), trusted={VICTIM_IP: VICTIM_MAC.upper()})
    alerts = d.process(ev(ARP_REQUEST, VICTIM_IP, EVIL_MAC, GW_IP, 0))
    assert alerts[0].rule == "MAC_CHANGED" and alerts[0].severity is Severity.CRITICAL


def test_eth_arp_mismatch():
    d = make()
    alerts = d.process(ev(ARP_REPLY, VICTIM_IP, VICTIM_MAC, GW_IP, 0, eth_src=EVIL_MAC))
    assert "ETH_ARP_MISMATCH" in rules(alerts)


def test_mac_claiming_many_ips():
    d = make(multi_ip_threshold=3)
    out = []
    for i in range(3):
        out += d.process(ev(ARP_REQUEST, f"10.0.0.{100 + i}", EVIL_MAC, GW_IP, i))
    assert "MAC_MULTI_IP" in rules(out)


def test_unsolicited_reply_flood():
    d = make(flood_threshold=5, flood_window=10)
    out = []
    for i in range(5):
        out += d.process(ev(ARP_REPLY, "10.0.0.66", EVIL_MAC, VICTIM_IP, i * 0.5))
    assert "UNSOLICITED_FLOOD" in rules(out)


def test_solicited_replies_do_not_count_as_flood():
    d = make(flood_threshold=3)
    out = []
    for i in range(10):
        out += d.process(ev(ARP_REQUEST, VICTIM_IP, VICTIM_MAC, GW_IP, i))
        out += d.process(ev(ARP_REPLY, GW_IP, GW_MAC, VICTIM_IP, i + 0.01))
    assert out == []


def test_cooldown_suppresses_duplicates():
    d = make(alert_cooldown=30)
    d.process(ev(ARP_REPLY, GW_IP, GW_MAC, VICTIM_IP, 0))
    first = d.process(ev(ARP_REPLY, GW_IP, EVIL_MAC, VICTIM_IP, 1))
    second = d.process(ev(ARP_REPLY, GW_IP, EVIL_MAC, VICTIM_IP, 2))
    later = d.process(ev(ARP_REPLY, GW_IP, EVIL_MAC, VICTIM_IP, 40))
    assert "GATEWAY_SPOOF" in rules(first)
    assert "GATEWAY_SPOOF" not in rules(second)
    assert "GATEWAY_SPOOF" in rules(later)


def test_arp_probes_are_ignored():
    d = make()
    assert d.process(ev(ARP_REQUEST, "0.0.0.0", VICTIM_MAC, VICTIM_IP, 0)) == []
    assert d.stats["packets"] == 1 and not d.bindings


def test_alert_serializes_to_json_dict():
    d = make()
    d.process(ev(ARP_REPLY, GW_IP, GW_MAC, VICTIM_IP, 0))
    alert = d.process(ev(ARP_REPLY, GW_IP, EVIL_MAC, VICTIM_IP, 1))[0]
    data = alert.to_dict()
    assert data["severity"] == "critical" and data["mitre"] == "T1557.002"
