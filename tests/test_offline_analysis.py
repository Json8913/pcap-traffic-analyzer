import sys
from unittest.mock import patch
import pytest
from scapy.all import DNS, DNSQR, IP, IPv6, TCP, UDP
import pcap_summary as app

def run(monkeypatch, capsys, packets, top=5):
    monkeypatch.setattr(app, "rdpcap", lambda _: packets)
    with patch.object(sys, "argv", ["pcap_summary.py", "synthetic.pcap", "--top", str(top)]):
        app.main()
    return capsys.readouterr().out

def test_empty_capture(monkeypatch, capsys):
    output = run(monkeypatch, capsys, [])
    assert "Packets: 0" in output
    assert "DNS packets: 0" in output

def test_protocol_and_dns_counts(monkeypatch, capsys):
    packets = [
        IP(src="10.0.0.5", dst="10.0.0.1") / TCP(dport=443, flags="S"),
        IP(src="10.0.0.8", dst="10.0.0.1") / UDP(dport=53) / DNS(rd=1, qd=DNSQR(qname="example.test"))
    ]
    output = run(monkeypatch, capsys, packets)
    assert "Packets: 2" in output
    assert "TCP: 1" in output
    assert "UDP: 1" in output
    assert "DNS packets: 1" in output
    assert "example.test: 1" in output

def test_ipv6_addresses():
    packet = IPv6(src="2001:db8::1", dst="2001:db8::2") / TCP(dport=80)
    assert app.endpoint_pair(packet) == "2001:db8::1 -> 2001:db8::2"

def test_top_limits_endpoint_rows(monkeypatch, capsys):
    packets = [IP(src=f"10.0.0.{i}", dst="10.0.0.100") / TCP(dport=80) for i in (1, 2, 3)]
    assert run(monkeypatch, capsys, packets, 1).count(" -> ") == 1

def test_rejects_invalid_top():
    with patch.object(sys, "argv", ["pcap_summary.py", "synthetic.pcap", "--top", "0"]):
        with pytest.raises(SystemExit) as exc:
            app.main()
    assert exc.value.code == 2
