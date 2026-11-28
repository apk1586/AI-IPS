
from scapy.all import IP, TCP, UDP, ICMP

from backend.packet_analyzer import extract_packet_features


def test_tcp_packet_extraction():

    packet = (
        IP(src="192.168.1.10", dst="192.168.1.20")
        / TCP(sport=50000, dport=443, flags="S")
    )

    result = extract_packet_features(packet)

    assert result["source_ip"] == "192.168.1.10"
    assert result["destination_ip"] == "192.168.1.20"
    assert result["protocol"] == "TCP"
    assert result["source_port"] == 50000
    assert result["destination_port"] == 443


def test_udp_packet_extraction():

    packet = (
        IP(src="192.168.1.10", dst="8.8.8.8")
        / UDP(sport=53000, dport=53)
    )

    result = extract_packet_features(packet)

    assert result["protocol"] == "UDP"
    assert result["destination_port"] == 53


def test_icmp_packet_extraction():

    packet = (
        IP(src="192.168.1.10", dst="192.168.1.1")
        / ICMP()
    )

    result = extract_packet_features(packet)

    assert result["protocol"] == "ICMP"
    assert result["source_port"] is None


def test_non_ip_packet():

    result = extract_packet_features(
        ICMP()
    )

    assert result is None
