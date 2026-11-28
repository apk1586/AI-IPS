
from backend.detector import ThreatDetector


def make_packet(
    destination_port=443,
    destination_ip="192.168.0.100",
    flags="S",
):
    return {
        "source_ip": "10.0.0.50",
        "destination_ip": destination_ip,
        "protocol": "TCP",
        "source_port": 50000,
        "destination_port": destination_port,
        "tcp_flags": flags,
        "packet_size": 60,
        "ttl": 64,
    }


def test_port_scan_detection():

    engine = ThreatDetector()

    alerts = []

    for port in range(1, 21):
        result = engine.inspect(
            make_packet(destination_port=port),
            now=100 + port * 0.1,
        )
        alerts.extend(result)

    assert any(
        alert["attack_type"] == "PORT_SCAN"
        for alert in alerts
    )


def test_syn_flood_heuristic():

    engine = ThreatDetector()

    alerts = []

    for i in range(30):
        result = engine.inspect(
            make_packet(destination_port=443),
            now=200 + i * 0.05,
        )
        alerts.extend(result)

    assert any(
        alert["attack_type"] == "SYN_FLOOD"
        for alert in alerts
    )


def test_auth_connection_burst():

    engine = ThreatDetector()

    alerts = []

    for i in range(8):
        result = engine.inspect(
            make_packet(destination_port=22),
            now=300 + i * 0.2,
        )
        alerts.extend(result)

    assert any(
        alert["attack_type"] == "AUTH_CONNECTION_BURST"
        for alert in alerts
    )


def test_normal_traffic_does_not_trigger_alert():

    engine = ThreatDetector()

    alerts = engine.inspect(
        make_packet(
            destination_port=443,
            flags="A",
        ),
        now=400,
    )

    assert alerts == []
    assert len(engine.history) == 0


def test_udp_does_not_trigger_tcp_rules():

    engine = ThreatDetector()

    packet = make_packet()

    packet["protocol"] = "UDP"
    packet["tcp_flags"] = None

    alerts = engine.inspect(packet, now=500)

    assert alerts == []


def test_source_tracking_is_bounded():
    engine = ThreatDetector(max_tracked_sources=1)

    engine.inspect(make_packet(), now=600)
    second_source = make_packet()
    second_source["source_ip"] = "10.0.0.51"
    engine.inspect(second_source, now=601)

    assert len(engine.history) == 1
    assert "10.0.0.51" in engine.history
