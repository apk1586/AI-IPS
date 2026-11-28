
"""
AI-IPS Network Packet Analyzer

Phase 2:
- Enumerate network interfaces
- Capture IPv4 packets
- Extract metadata
- Log network activity

No packet blocking or modification.
"""

import json
import time
from datetime import datetime, timezone
from threading import Event, Thread

from scapy.all import (
    ICMP,
    IP,
    TCP,
    UDP,
    conf,
    get_if_list,
    sniff,
)

from backend.config import PACKET_LOG_ENABLED_BY_DEFAULT, PACKET_LOG_FILE
from backend.detector import detector
from backend.flow_model import FlowModelMonitor
from backend.logging_utils import jsonl_logger

logger = jsonl_logger("AI_IPS.PacketAnalyzer", PACKET_LOG_FILE)


def list_interfaces():
    """Display available network interfaces."""

    interfaces = get_if_list()

    print("\nAvailable Network Interfaces")
    print("=" * 70)

    for index, name in enumerate(interfaces):
        description = "Description unavailable"

        try:
            iface = conf.ifaces.dev_from_name(name)

            if iface:
                description = getattr(
                    iface,
                    "description",
                    description
                )

        except (KeyError, ValueError):
            description = "Description unavailable"

        print(f"[{index}] {name}")
        print(f"    {description}")

    return interfaces


def extract_packet_features(packet):
    """
    Extract useful metadata from an IPv4 packet.

    Payload contents are not collected.
    """

    if IP not in packet:
        return None

    ip_layer = packet[IP]

    protocol = "OTHER"
    source_port = None
    destination_port = None
    tcp_flags = None

    if TCP in packet:
        protocol = "TCP"

        source_port = int(packet[TCP].sport)
        destination_port = int(packet[TCP].dport)

        tcp_flags = str(packet[TCP].flags)

    elif UDP in packet:
        protocol = "UDP"

        source_port = int(packet[UDP].sport)
        destination_port = int(packet[UDP].dport)

    elif ICMP in packet:
        protocol = "ICMP"

    features = {
        "timestamp": datetime.now(
            timezone.utc
        ).isoformat(),

        "source_ip": ip_layer.src,
        "destination_ip": ip_layer.dst,

        "protocol": protocol,

        "source_port": source_port,
        "destination_port": destination_port,

        "packet_size": len(packet),

        "ip_packet_size": int(ip_layer.len or len(ip_layer)),

        "ttl": int(ip_layer.ttl),

        "tcp_flags": tcp_flags,
    }

    return features


def log_packet(features):
    """Save packet metadata as JSON Lines."""

    logger.info(
        json.dumps(features, ensure_ascii=False)
    )



def process_packet(
    packet,
    model_monitor=None,
    verbose_packets=False,
    log_packets=True,
):
    """Process captured packets and inspect them for threats."""

    features = extract_packet_features(packet)

    if features is None:
        return

    if log_packets:
        log_packet(features)

    # Send packet features to the detection engine
    alerts = detector.inspect(features)

    # CIC predictions are written to a separate log and never block traffic.
    if model_monitor is not None:
        model_monitor.observe_packet(packet, features)

    # Display packet information
    if verbose_packets:
        print(
            f"[{features['protocol']}] "
            f"{features['source_ip']}:"
            f"{features['source_port']} -> "
            f"{features['destination_ip']}:"
            f"{features['destination_port']} | "
            f"Size: {features['packet_size']} bytes"
        )

    if alerts:
        print(
            f"[+] {len(alerts)} security alert(s) generated."
        )

def start_capture(
    interface,
    packet_count=0,
    bpf_filter="ip",
    verbose_packets=False,
    log_packets=PACKET_LOG_ENABLED_BY_DEFAULT,
):
    """
    Start passive network monitoring.

    packet_count=0 means capture continuously.
    """

    print("\nStarting AI-IPS Packet Analyzer")
    print("=" * 70)

    print(f"Interface: {interface}")
    print(f"Packet limit: {packet_count or 'Unlimited'}")
    print(f"BPF filter: {bpf_filter}")
    print("Mode: MONITORING ONLY")
    print("\nPress Ctrl+C to stop.\n")

    # Load and validate the model before starting capture so configuration
    # errors are reported before the monitoring process begins.
    model_monitor = FlowModelMonitor()
    stop_expiration = Event()
    expiration_errors = []

    def expire_idle_flows():
        while not stop_expiration.wait(1):
            try:
                model_monitor.expire()
            except Exception as error:  # noqa: BLE001
                expiration_errors.append(error)
                print(f"[ERROR] Flow expiration stopped: {error}")
                stop_expiration.set()
                return

    expiration_thread = Thread(
        target=expire_idle_flows,
        name="ai-ips-flow-expiration",
        daemon=True,
    )
    expiration_thread.start()
    captured_packets = 0
    capture_started = time.monotonic()
    capture_error = None

    def handle_packet(packet):
        nonlocal captured_packets
        captured_packets += 1
        process_packet(
            packet,
            model_monitor,
            verbose_packets=verbose_packets,
            log_packets=log_packets,
        )
        if not verbose_packets and captured_packets % 10_000 == 0:
            elapsed = max(time.monotonic() - capture_started, 0.001)
            print(
                f"[+] Captured {captured_packets:,} packets "
                f"({captured_packets / elapsed:,.0f} packets/s)"
            )

    try:
        sniff(
            iface=interface,
            filter=bpf_filter,
            prn=handle_packet,
            count=packet_count,
            store=False,
        )

    except PermissionError as error:
        capture_error = error
    except KeyboardInterrupt:
        print("\nCapture stopped by user.")
    except Exception as error:  # noqa: BLE001
        capture_error = error

    finally:
        stop_expiration.set()
        expiration_thread.join()
        try:
            final_predictions = model_monitor.flush()
        except Exception as error:
            raise RuntimeError(
                f"Failed to flush model flows during shutdown: {error}"
            ) from error
        if final_predictions:
            print(
                f"[+] Logged {len(final_predictions)} final flow "
                "prediction(s)."
            )
        if expiration_errors:
            raise RuntimeError(
                "Live flow expiration or model inference failed."
            ) from expiration_errors[0]
        dropped_flow_packets = model_monitor.tracker.dropped_packets
        if dropped_flow_packets:
            print(
                "[WARNING] Flow capacity was reached; "
                f"{dropped_flow_packets:,} packets were not added "
                "to model flows."
            )
        elapsed = max(time.monotonic() - capture_started, 0.001)
        print(
            f"[+] Capture summary: {captured_packets:,} packets in "
            f"{elapsed:.1f}s ({captured_packets / elapsed:,.0f} packets/s)"
        )
        print("\nPacket analyzer stopped.")
    if capture_error is not None:
        if isinstance(capture_error, PermissionError):
            raise RuntimeError(
                "Administrator privileges are required for packet capture."
            ) from capture_error
        raise RuntimeError(
            f"Packet capture failed: {capture_error}"
        ) from capture_error
