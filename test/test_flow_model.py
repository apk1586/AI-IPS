import math

import pytest
from scapy.all import IP, TCP, Raw

from backend import flow_model, packet_analyzer
from backend.flow_model import CIC_FEATURES, CICFlowTracker, FlowModelMonitor


def make_tcp_packet(source, destination, source_port, destination_port, flags, payload, timestamp):
    packet = (
        IP(src=source, dst=destination)
        / TCP(sport=source_port, dport=destination_port, flags=flags)
        / Raw(load=payload)
    )
    packet.time = timestamp
    return packet


def packet_features(packet):
    return {
        "protocol": "TCP",
        "source_ip": packet[IP].src,
        "destination_ip": packet[IP].dst,
        "source_port": int(packet[TCP].sport),
        "destination_port": int(packet[TCP].dport),
    }


def test_tracker_aggregates_both_directions_and_expires_flow():
    tracker = CICFlowTracker(idle_timeout=60)
    forward = make_tcp_packet(
        "192.0.2.10", "192.0.2.20", 50000, 443, "S", b"abc", 100.0
    )
    backward = make_tcp_packet(
        "192.0.2.20", "192.0.2.10", 443, 50000, "SA", b"de", 100.25
    )

    assert tracker.observe(forward, packet_features(forward)) == []
    assert tracker.observe(backward, packet_features(backward)) == []

    completed = tracker.expire(now=161.0)
    assert len(completed) == 1
    flow, row = completed[0]

    assert flow.forward_source == ("192.0.2.10", 50000)
    assert row["Total Fwd Packets"] == 1
    assert row["Total Backward Packets"] == 1
    assert row["Total Length of Fwd Packets"] == 3
    assert row["Total Length of Bwd Packets"] == 2
    assert row["Flow IAT Mean"] == 250000
    assert row["SYN Flag Count"] == 2
    assert row["Init_Win_bytes_backward"] == 8192
    assert list(row) == CIC_FEATURES
    assert math.isnan(row["Fwd Avg Bytes/Bulk"])


def test_flow_monitor_logs_prediction_when_flow_expires(monkeypatch):
    class FakePredictor:
        def predict_many(self, feature_rows):
            return [{
                "prediction": "PortScan",
                "confidence": 0.91,
                "probabilities": {"BENIGN": 0.09, "PortScan": 0.91},
            } for _ in feature_rows]

    logged = []
    monkeypatch.setattr(
        flow_model,
        "_log_prediction",
        lambda value: logged.append(value),
    )

    monitor = FlowModelMonitor(
        predictor=FakePredictor(),
        idle_timeout=60,
    )
    packet = make_tcp_packet(
        "192.0.2.10", "192.0.2.20", 50000, 443, "S", b"", 100.0
    )
    monitor.observe_packet(packet, packet_features(packet))

    predictions = monitor.expire(now=161.0)

    assert len(predictions) == 1
    assert predictions[0]["prediction"] == "PortScan"
    assert predictions[0]["confidence"] == 0.91
    assert len(logged) == 1
    assert logged[0]["prediction"] == "PortScan"


def test_flow_monitor_batches_predictions(monkeypatch):
    class FakePredictor:
        def __init__(self):
            self.batch_sizes = []

        def predict_many(self, feature_rows):
            self.batch_sizes.append(len(feature_rows))
            return [
                {
                    "prediction": "BENIGN",
                    "confidence": 0.9,
                    "probabilities": {"BENIGN": 0.9},
                }
                for _ in feature_rows
            ]

    logged = []
    monkeypatch.setattr(
        flow_model,
        "_log_prediction",
        lambda value: logged.append(value),
    )
    predictor = FakePredictor()
    monitor = FlowModelMonitor(predictor=predictor)

    for source_port in (50000, 50001):
        packet = make_tcp_packet(
            "192.0.2.10",
            "192.0.2.20",
            source_port,
            443,
            "S",
            b"",
            100.0,
        )
        monitor.observe_packet(packet, packet_features(packet))

    predictions = monitor.flush()

    assert len(predictions) == 2
    assert predictor.batch_sizes == [2]
    assert len(logged) == 2


def test_flow_tracker_bounds_active_flow_state():
    tracker = CICFlowTracker(max_active_flows=1)
    first = make_tcp_packet(
        "192.0.2.10", "192.0.2.20", 50000, 443, "S", b"", 100.0
    )
    second = make_tcp_packet(
        "192.0.2.10", "192.0.2.20", 50001, 443, "S", b"", 100.1
    )

    tracker.observe(first, packet_features(first))
    tracker.observe(second, packet_features(second))

    assert len(tracker.flows) == 1
    assert tracker.dropped_packets == 1


def test_packet_analyzer_forwards_packets_to_model_monitor(monkeypatch):
    observed = []

    class FakeMonitor:
        def observe_packet(self, packet, features):
            observed.append((packet, features))

    monkeypatch.setattr(packet_analyzer, "log_packet", lambda _features: None)
    monkeypatch.setattr(packet_analyzer.detector, "inspect", lambda _features: [])

    packet = make_tcp_packet(
        "192.0.2.10", "192.0.2.20", 50000, 443, "S", b"", 100.0
    )
    monitor = FakeMonitor()

    packet_analyzer.process_packet(packet, monitor)

    assert len(observed) == 1
    assert observed[0][0] is packet
    assert observed[0][1]["protocol"] == "TCP"


def test_packet_processing_can_skip_packet_disk_and_console_logging(
    monkeypatch,
    capsys,
):
    logged = []
    monkeypatch.setattr(
        packet_analyzer,
        "log_packet",
        lambda _features: logged.append(True),
    )
    monkeypatch.setattr(
        packet_analyzer.detector,
        "inspect",
        lambda _features: [],
    )
    packet = make_tcp_packet(
        "192.0.2.10", "192.0.2.20", 50000, 443, "S", b"", 100.0
    )

    packet_analyzer.process_packet(
        packet,
        verbose_packets=False,
        log_packets=False,
    )

    assert logged == []
    assert capsys.readouterr().out == ""


def test_interface_listing_handles_unknown_scapy_descriptions(
    monkeypatch,
    capsys,
):
    monkeypatch.setattr(
        packet_analyzer,
        "get_if_list",
        lambda: ["\\Device\\NPF_test"],
    )

    def unknown_interface(_name):
        raise ValueError("Unknown network interface")

    monkeypatch.setattr(
        packet_analyzer.conf.ifaces,
        "dev_from_name",
        unknown_interface,
    )

    assert packet_analyzer.list_interfaces() == ["\\Device\\NPF_test"]
    assert "Description unavailable" in capsys.readouterr().out


def test_capture_failure_is_reported_after_cleanup(monkeypatch):
    class FakeMonitor:
        class Tracker:
            dropped_packets = 0

        tracker = Tracker()

        def expire(self):
            return []

        def flush(self):
            return []

    monkeypatch.setattr(packet_analyzer, "FlowModelMonitor", FakeMonitor)
    monkeypatch.setattr(
        packet_analyzer,
        "sniff",
        lambda **_kwargs: (_ for _ in ()).throw(OSError("capture device failed")),
    )

    with pytest.raises(RuntimeError, match="Packet capture failed"):
        packet_analyzer.start_capture(
            interface="test-interface",
            packet_count=1,
        )
