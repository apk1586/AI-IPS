
"""
AI-IPS Main Application

Phase 2: Network Packet Monitoring
"""

import argparse

from backend.config import PACKET_LOG_ENABLED_BY_DEFAULT
from backend.packet_analyzer import (
    list_interfaces,
    start_capture,
)


def main():

    parser = argparse.ArgumentParser(
        description="AI-IPS Network Security System"
    )

    parser.add_argument(
        "--list-interfaces",
        action="store_true",
        help="Display available network interfaces",
    )

    parser.add_argument(
        "--interface",
        type=int,
        help="Network interface index",
    )

    parser.add_argument(
        "--count",
        type=int,
        default=0,
        help="Number of packets to capture; 0 means unlimited",
    )

    parser.add_argument(
        "--filter",
        default="ip",
        help="BPF packet capture filter",
    )

    parser.add_argument(
        "--verbose-packets",
        action="store_true",
        help="Print every captured packet (may reduce throughput)",
    )

    parser.add_argument(
        "--log-packets",
        action="store_true",
        default=PACKET_LOG_ENABLED_BY_DEFAULT,
        help="Write packet metadata to logs/network_traffic.jsonl",
    )

    args = parser.parse_args()

    print("=" * 55)
    print("       AI-IPS NETWORK SECURITY SYSTEM")
    print("=" * 55)

    if args.list_interfaces:
        list_interfaces()
        return

    if args.count < 0:
        parser.error("--count cannot be negative")

    if args.interface is None:
        parser.error(
            "Provide --interface INDEX or use --list-interfaces"
        )

    interfaces = list_interfaces()

    if args.interface >= len(interfaces):
        parser.error("Invalid network interface index")

    selected_interface = interfaces[args.interface]

    start_capture(
        interface=selected_interface,
        packet_count=args.count,
        bpf_filter=args.filter,
        verbose_packets=args.verbose_packets,
        log_packets=args.log_packets,
    )


if __name__ == "__main__":
    main()
