
"""
AI-IPS Hybrid Network Threat Detector

Detects:
1. TCP port scanning
2. High-volume TCP SYN activity
3. Repeated authentication-service connection attempts

Monitoring only. No blocking.
"""

import time
from collections import OrderedDict, deque
from threading import RLock

from backend.config import MONITORING_MODE
from security.logger import log_alert
from security.rules import (
    ALERT_COOLDOWN,
    AUTH_ATTEMPT_THRESHOLD,
    AUTH_PORTS,
    AUTH_WINDOW,
    PORT_SCAN_THRESHOLD,
    PORT_SCAN_WINDOW,
    RISK_SCORES,
    SYN_FLOOD_THRESHOLD,
    SYN_WINDOW,
    UDP_PORT_SCAN_THRESHOLD,
    UDP_PORT_SCAN_WINDOW,
)

MAX_TRACKED_SOURCES = 50_000
MAX_ALERT_KEYS = 50_000


class ThreatDetector:

    def __init__(
        self,
        max_tracked_sources=MAX_TRACKED_SOURCES,
        max_alert_keys=MAX_ALERT_KEYS,
    ):
        if max_tracked_sources <= 0 or max_alert_keys <= 0:
            raise ValueError("Detector state limits must be greater than zero.")

        self.lock = RLock()

        # Source IP -> packet event history
        self.history = OrderedDict()
        self.max_tracked_sources = max_tracked_sources

        # Alert suppression
        self.last_alert = OrderedDict()
        self.max_alert_keys = max_alert_keys

        print("[+] Threat detection engine initialized")
        print(f"[+] Monitoring mode: {MONITORING_MODE}")

    def _clean_history(self, source_ip, now):

        events = self.history[source_ip]

        oldest_window = max(
            PORT_SCAN_WINDOW,
            UDP_PORT_SCAN_WINDOW,
            SYN_WINDOW,
            AUTH_WINDOW
        )

        while events and now - events[0]["time"] > oldest_window:
            events.popleft()

    def _alert(
        self,
        source_ip,
        destination_ip,
        attack_type,
        risk_score,
        description,
        now,
        evidence,
    ):

        key = (
            source_ip,
            destination_ip,
            attack_type
        )

        last_time = self.last_alert.get(key)
        if last_time is not None:
            self.last_alert.move_to_end(key)

        if (
            last_time is not None
            and now - last_time < ALERT_COOLDOWN
        ):
            return None

        if key not in self.last_alert and len(self.last_alert) >= self.max_alert_keys:
            self.last_alert.popitem(last=False)
        self.last_alert[key] = now

        severity = (
            "CRITICAL" if risk_score >= 80
            else "HIGH" if risk_score >= 60
            else "MEDIUM"
        )

        event = {
            "source_ip": source_ip,
            "destination_ip": destination_ip,
            "attack_type": attack_type,
            "severity": severity,
            "risk_score": risk_score,
            "description": description,
            "evidence": evidence,
            "action": "ALERT_ONLY",
        }

        log_alert(event)

        print(
            f"\n[!] SECURITY ALERT: {attack_type}"
            f"\n    Source: {source_ip}"
            f"\n    Destination: {destination_ip}"
            f"\n    Severity: {severity}"
            f"\n    Risk score: {risk_score}/100\n"
        )

        return event

    def _events_for_source(self, source_ip):
        events = self.history.get(source_ip)
        if events is None:
            if len(self.history) >= self.max_tracked_sources:
                self.history.popitem(last=False)
            events = deque()
            self.history[source_ip] = events
        else:
            self.history.move_to_end(source_ip)
        return events

    def inspect(self, features, now=None):
        """
        Analyze one extracted packet.

        Returns a list of generated alerts.
        """

        if now is None:
            now = time.monotonic()

        source_ip = features["source_ip"]
        destination_ip = features["destination_ip"]

        protocol = features["protocol"]
        destination_port = features["destination_port"]
        flags = features["tcp_flags"]

        alerts = []

        if protocol not in {"TCP", "UDP"}:
            return alerts

        if destination_port is None:
            return alerts

        if protocol == "UDP":
            with self.lock:
                events = self._events_for_source(source_ip)
                events.append({
                    "time": now,
                    "destination_ip": destination_ip,
                    "destination_port": destination_port,
                    "protocol": "UDP",
                    "initial_syn": False,
                })
                self._clean_history(source_ip, now)

                scan_events = [
                    event for event in events
                    if (
                        event["protocol"] == "UDP"
                        and now - event["time"] <= UDP_PORT_SCAN_WINDOW
                        and event["destination_ip"] == destination_ip
                    )
                ]
                unique_ports = {
                    event["destination_port"]
                    for event in scan_events
                }

                if len(unique_ports) >= UDP_PORT_SCAN_THRESHOLD:
                    alert = self._alert(
                        source_ip,
                        destination_ip,
                        "UDP_PORT_SCAN",
                        RISK_SCORES["UDP_PORT_SCAN"],
                        "UDP packets reached multiple destination ports.",
                        now,
                        {
                            "unique_destination_ports": len(unique_ports),
                            "window_seconds": UDP_PORT_SCAN_WINDOW,
                        },
                    )
                    if alert:
                        alerts.append(alert)
            return alerts

        # Only count initial TCP SYN packets.
        is_initial_syn = (
            flags is not None
            and "S" in flags
            and "A" not in flags
        )

        if not is_initial_syn:
            return alerts

        with self.lock:
            events = self._events_for_source(source_ip)

            events.append({
                "time": now,
                "destination_ip": destination_ip,
                "destination_port": destination_port,
                "protocol": "TCP",
                "initial_syn": True,
            })

            self._clean_history(source_ip, now)

            # ---------------------------------
            # RULE 1: TCP PORT SCAN DETECTION
            # ---------------------------------

            scan_events = [
                e for e in events
                if (
                    e["protocol"] == "TCP"
                    and now - e["time"] <= PORT_SCAN_WINDOW
                    and e["destination_ip"] == destination_ip
                    and e["initial_syn"]
                )
            ]

            unique_ports = {
                e["destination_port"]
                for e in scan_events
            }

            if len(unique_ports) >= PORT_SCAN_THRESHOLD:

                alert = self._alert(
                    source_ip,
                    destination_ip,
                    "PORT_SCAN",
                    RISK_SCORES["PORT_SCAN"],
                    "Multiple destination ports received initial TCP SYN packets.",
                    now,
                    {
                        "unique_destination_ports": len(unique_ports),
                        "window_seconds": PORT_SCAN_WINDOW,
                    },
                )

                if alert:
                    alerts.append(alert)

            # ---------------------------------
            # RULE 2: TCP SYN FLOOD HEURISTIC
            # ---------------------------------

            syn_events = [
                e for e in events
                if (
                    e["protocol"] == "TCP"
                    and now - e["time"] <= SYN_WINDOW
                    and e["initial_syn"]
                    and e["destination_ip"] == destination_ip
                )
            ]

            if len(syn_events) >= SYN_FLOOD_THRESHOLD:

                alert = self._alert(
                    source_ip,
                    destination_ip,
                    "SYN_FLOOD",
                    RISK_SCORES["SYN_FLOOD"],
                    "High volume of initial TCP SYN packets observed.",
                    now,
                    {
                        "syn_packets": len(syn_events),
                        "window_seconds": SYN_WINDOW,
                    },
                )

                if alert:
                    alerts.append(alert)

            # ---------------------------------
            # RULE 3: AUTH CONNECTION BURST
            # ---------------------------------

            if (
                is_initial_syn
                and destination_port in AUTH_PORTS
            ):

                auth_events = [
                    e for e in events
                    if (
                        e["protocol"] == "TCP"
                        and now - e["time"] <= AUTH_WINDOW
                        and e["destination_ip"] == destination_ip
                        and e["destination_port"] == destination_port
                        and e["initial_syn"]
                    )
                ]

                if len(auth_events) >= AUTH_ATTEMPT_THRESHOLD:

                    alert = self._alert(
                        source_ip,
                        destination_ip,
                        "AUTH_CONNECTION_BURST",
                        RISK_SCORES["AUTH_CONNECTION_BURST"],
                        "Repeated TCP connection attempts to an authentication-related service.",
                        now,
                        {
                            "connection_attempts": len(auth_events),
                            "destination_port": destination_port,
                            "window_seconds": AUTH_WINDOW,
                        },
                    )

                    if alert:
                        alerts.append(alert)

        return alerts


# Shared detector instance
detector = ThreatDetector()
