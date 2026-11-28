"""Passive flow aggregation and CIC model inference."""

import heapq
import json
import math
import time
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from threading import RLock

import joblib
import pandas as pd
from scapy.all import TCP, UDP

from backend.config import PROJECT_ROOT
from backend.logging_utils import jsonl_logger

MODEL_FILE = PROJECT_ROOT / "ai_model" / "models" / "cic_v3.joblib"
PREDICTION_FILE = PROJECT_ROOT / "logs" / "ml_predictions.jsonl"
FLOW_IDLE_TIMEOUT_SECONDS = 60
IDLE_GAP_MICROSECONDS = 2_000_000
MAX_ACTIVE_FLOWS = 50_000

CIC_FEATURES = [
    "Destination Port",
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Fwd Packet Length Max",
    "Fwd Packet Length Min",
    "Fwd Packet Length Mean",
    "Fwd Packet Length Std",
    "Bwd Packet Length Max",
    "Bwd Packet Length Min",
    "Bwd Packet Length Mean",
    "Bwd Packet Length Std",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Flow IAT Mean",
    "Flow IAT Std",
    "Flow IAT Max",
    "Flow IAT Min",
    "Fwd IAT Total",
    "Fwd IAT Mean",
    "Fwd IAT Std",
    "Fwd IAT Max",
    "Fwd IAT Min",
    "Bwd IAT Total",
    "Bwd IAT Mean",
    "Bwd IAT Std",
    "Bwd IAT Max",
    "Bwd IAT Min",
    "Fwd PSH Flags",
    "Bwd PSH Flags",
    "Fwd URG Flags",
    "Bwd URG Flags",
    "Fwd Header Length",
    "Bwd Header Length",
    "Fwd Packets/s",
    "Bwd Packets/s",
    "Min Packet Length",
    "Max Packet Length",
    "Packet Length Mean",
    "Packet Length Std",
    "Packet Length Variance",
    "FIN Flag Count",
    "SYN Flag Count",
    "RST Flag Count",
    "PSH Flag Count",
    "ACK Flag Count",
    "URG Flag Count",
    "CWE Flag Count",
    "ECE Flag Count",
    "Down/Up Ratio",
    "Average Packet Size",
    "Avg Fwd Segment Size",
    "Avg Bwd Segment Size",
    "Fwd Avg Bytes/Bulk",
    "Fwd Avg Packets/Bulk",
    "Fwd Avg Bulk Rate",
    "Bwd Avg Bytes/Bulk",
    "Bwd Avg Packets/Bulk",
    "Bwd Avg Bulk Rate",
    "Subflow Fwd Packets",
    "Subflow Fwd Bytes",
    "Subflow Bwd Packets",
    "Subflow Bwd Bytes",
    "Init_Win_bytes_forward",
    "Init_Win_bytes_backward",
    "act_data_pkt_fwd",
    "min_seg_size_forward",
    "Active Mean",
    "Active Std",
    "Active Max",
    "Active Min",
    "Idle Mean",
    "Idle Std",
    "Idle Max",
    "Idle Min",
]

_prediction_logger = jsonl_logger(
    "AI_IPS.ModelPrediction",
    PREDICTION_FILE,
)


def _log_prediction(event):
    _prediction_logger.info(json.dumps(event, ensure_ascii=False))


class _Moments:
    def __init__(self):
        self.count = 0
        self.total = 0.0
        self.squared_total = 0.0
        self.minimum = math.inf
        self.maximum = -math.inf

    def add(self, value):
        value = float(value)
        self.count += 1
        self.total += value
        self.squared_total += value * value
        self.minimum = min(self.minimum, value)
        self.maximum = max(self.maximum, value)

    @property
    def mean(self):
        return self.total / self.count if self.count else 0.0

    @property
    def variance(self):
        if not self.count:
            return 0.0
        return max(0.0, self.squared_total / self.count - self.mean ** 2)

    @property
    def std(self):
        return math.sqrt(self.variance)

    @property
    def minimum_or_zero(self):
        return self.minimum if self.count else 0.0

    @property
    def maximum_or_zero(self):
        return self.maximum if self.count else 0.0


@dataclass
class _Flow:
    protocol: str
    forward_source: tuple
    forward_destination: tuple
    first_seen: float
    last_seen: float
    packet_counts: list = field(default_factory=lambda: [0, 0])
    payload_totals: list = field(default_factory=lambda: [0, 0])
    header_totals: list = field(default_factory=lambda: [0, 0])
    packet_lengths: list = field(default_factory=lambda: [_Moments(), _Moments()])
    flow_iat: _Moments = field(default_factory=_Moments)
    directional_iat: list = field(
        default_factory=lambda: [_Moments(), _Moments()]
    )
    last_direction_time: list = field(default_factory=lambda: [None, None])
    flags: Counter = field(default_factory=Counter)
    directional_flags: list = field(
        default_factory=lambda: [Counter(), Counter()]
    )
    initial_windows: list = field(default_factory=lambda: [None, None])
    forward_data_packets: int = 0
    minimum_forward_header: float = math.inf
    active: _Moments = field(default_factory=_Moments)
    idle: _Moments = field(default_factory=_Moments)
    active_start: float = None
    active_end: float = None

    def add_packet(
        self,
        timestamp,
        direction,
        payload_length,
        header_length,
        flags,
        window,
    ):
        timestamp_us = timestamp * 1_000_000
        previous_time = self.last_seen * 1_000_000

        if sum(self.packet_counts):
            interval = max(0.0, timestamp_us - previous_time)
            self.flow_iat.add(interval)

            prior_direction_time = self.last_direction_time[direction]
            if prior_direction_time is not None:
                self.directional_iat[direction].add(
                    max(0.0, timestamp_us - prior_direction_time)
                )

            if interval > IDLE_GAP_MICROSECONDS:
                if self.active_start is not None and self.active_end is not None:
                    self.active.add(self.active_end - self.active_start)
                self.idle.add(interval)
                self.active_start = timestamp_us
            elif self.active_start is None:
                self.active_start = previous_time

            self.active_end = timestamp_us
        else:
            self.active_start = timestamp_us
            self.active_end = timestamp_us

        self.last_direction_time[direction] = timestamp_us
        self.last_seen = max(self.last_seen, timestamp)

        self.packet_counts[direction] += 1
        self.payload_totals[direction] += payload_length
        self.header_totals[direction] += header_length
        self.packet_lengths[direction].add(payload_length)

        if flags is not None:
            for name, mask in (
                ("FIN", 0x01),
                ("SYN", 0x02),
                ("RST", 0x04),
                ("PSH", 0x08),
                ("ACK", 0x10),
                ("URG", 0x20),
                ("ECE", 0x40),
                ("CWE", 0x80),
            ):
                if flags & mask:
                    self.flags[name] += 1
                    self.directional_flags[direction][name] += 1

            if self.initial_windows[direction] is None:
                self.initial_windows[direction] = window

        if direction == 0:
            if payload_length > 0:
                self.forward_data_packets += 1
            if header_length > 0:
                self.minimum_forward_header = min(
                    self.minimum_forward_header,
                    header_length,
                )

    def features(self):
        duration_us = max(0.0, (self.last_seen - self.first_seen) * 1_000_000)
        total_packets = sum(self.packet_counts)
        total_payload = sum(self.payload_totals)
        forward = self.packet_lengths[0]
        backward = self.packet_lengths[1]

        if self.active_start is not None and self.active_end is not None:
            self.active.add(self.active_end - self.active_start)

        def rate(value):
            return value * 1_000_000 / duration_us if duration_us else 0.0

        def iat_values(stats):
            return (
                stats.total,
                stats.mean,
                stats.std,
                stats.maximum_or_zero,
                stats.minimum_or_zero,
            )

        features = {
            "Destination Port": self.forward_destination[1],
            "Flow Duration": duration_us,
            "Total Fwd Packets": self.packet_counts[0],
            "Total Backward Packets": self.packet_counts[1],
            "Total Length of Fwd Packets": self.payload_totals[0],
            "Total Length of Bwd Packets": self.payload_totals[1],
            "Fwd Packet Length Max": forward.maximum_or_zero,
            "Fwd Packet Length Min": forward.minimum_or_zero,
            "Fwd Packet Length Mean": forward.mean,
            "Fwd Packet Length Std": forward.std,
            "Bwd Packet Length Max": backward.maximum_or_zero,
            "Bwd Packet Length Min": backward.minimum_or_zero,
            "Bwd Packet Length Mean": backward.mean,
            "Bwd Packet Length Std": backward.std,
            "Flow Bytes/s": rate(total_payload),
            "Flow Packets/s": rate(total_packets),
            "Flow IAT Mean": self.flow_iat.mean,
            "Flow IAT Std": self.flow_iat.std,
            "Flow IAT Max": self.flow_iat.maximum_or_zero,
            "Flow IAT Min": self.flow_iat.minimum_or_zero,
            "Fwd IAT Total": iat_values(self.directional_iat[0])[0],
            "Fwd IAT Mean": iat_values(self.directional_iat[0])[1],
            "Fwd IAT Std": iat_values(self.directional_iat[0])[2],
            "Fwd IAT Max": iat_values(self.directional_iat[0])[3],
            "Fwd IAT Min": iat_values(self.directional_iat[0])[4],
            "Bwd IAT Total": iat_values(self.directional_iat[1])[0],
            "Bwd IAT Mean": iat_values(self.directional_iat[1])[1],
            "Bwd IAT Std": iat_values(self.directional_iat[1])[2],
            "Bwd IAT Max": iat_values(self.directional_iat[1])[3],
            "Bwd IAT Min": iat_values(self.directional_iat[1])[4],
            "Fwd PSH Flags": self.directional_flags[0]["PSH"],
            "Bwd PSH Flags": self.directional_flags[1]["PSH"],
            "Fwd URG Flags": self.directional_flags[0]["URG"],
            "Bwd URG Flags": self.directional_flags[1]["URG"],
            "Fwd Header Length": self.header_totals[0],
            "Bwd Header Length": self.header_totals[1],
            "Fwd Packets/s": rate(self.packet_counts[0]),
            "Bwd Packets/s": rate(self.packet_counts[1]),
            "Min Packet Length": min(
                forward.minimum_or_zero,
                backward.minimum_or_zero,
            ),
            "Max Packet Length": max(
                forward.maximum_or_zero,
                backward.maximum_or_zero,
            ),
            "Packet Length Mean": (
                total_payload / total_packets if total_packets else 0.0
            ),
            "Packet Length Std": 0.0,
            "Packet Length Variance": 0.0,
            "FIN Flag Count": self.flags["FIN"],
            "SYN Flag Count": self.flags["SYN"],
            "RST Flag Count": self.flags["RST"],
            "PSH Flag Count": self.flags["PSH"],
            "ACK Flag Count": self.flags["ACK"],
            "URG Flag Count": self.flags["URG"],
            "CWE Flag Count": self.flags["CWE"],
            "ECE Flag Count": self.flags["ECE"],
            "Down/Up Ratio": (
                self.packet_counts[1] / self.packet_counts[0]
                if self.packet_counts[0]
                else 0.0
            ),
            "Average Packet Size": (
                total_payload / total_packets if total_packets else 0.0
            ),
            "Avg Fwd Segment Size": forward.mean,
            "Avg Bwd Segment Size": backward.mean,
            "Fwd Avg Bytes/Bulk": math.nan,
            "Fwd Avg Packets/Bulk": math.nan,
            "Fwd Avg Bulk Rate": math.nan,
            "Bwd Avg Bytes/Bulk": math.nan,
            "Bwd Avg Packets/Bulk": math.nan,
            "Bwd Avg Bulk Rate": math.nan,
            "Subflow Fwd Packets": self.packet_counts[0],
            "Subflow Fwd Bytes": self.payload_totals[0],
            "Subflow Bwd Packets": self.packet_counts[1],
            "Subflow Bwd Bytes": self.payload_totals[1],
            "Init_Win_bytes_forward": (
                self.initial_windows[0]
                if self.initial_windows[0] is not None
                else -1
            ),
            "Init_Win_bytes_backward": (
                self.initial_windows[1]
                if self.initial_windows[1] is not None
                else -1
            ),
            "act_data_pkt_fwd": self.forward_data_packets,
            "min_seg_size_forward": (
                self.minimum_forward_header
                if self.minimum_forward_header != math.inf
                else 0
            ),
            "Active Mean": self.active.mean,
            "Active Std": self.active.std,
            "Active Max": self.active.maximum_or_zero,
            "Active Min": self.active.minimum_or_zero,
            "Idle Mean": self.idle.mean,
            "Idle Std": self.idle.std,
            "Idle Max": self.idle.maximum_or_zero,
            "Idle Min": self.idle.minimum_or_zero,
        }

        packet_stats = _Moments()
        for stats in self.packet_lengths:
            if stats.count:
                packet_stats.count += stats.count
                packet_stats.total += stats.total
                packet_stats.squared_total += stats.squared_total
                packet_stats.minimum = min(packet_stats.minimum, stats.minimum)
                packet_stats.maximum = max(packet_stats.maximum, stats.maximum)
        features["Packet Length Mean"] = packet_stats.mean
        features["Packet Length Std"] = packet_stats.std
        features["Packet Length Variance"] = packet_stats.variance
        features["Min Packet Length"] = packet_stats.minimum_or_zero
        features["Max Packet Length"] = packet_stats.maximum_or_zero

        return features


class CICFlowTracker:
    """Track bidirectional TCP/UDP flows and emit rows after idle expiry."""

    def __init__(
        self,
        idle_timeout=FLOW_IDLE_TIMEOUT_SECONDS,
        max_active_flows=MAX_ACTIVE_FLOWS,
    ):
        if idle_timeout <= 0:
            raise ValueError("idle_timeout must be greater than zero")
        if max_active_flows <= 0:
            raise ValueError("max_active_flows must be greater than zero")
        self.idle_timeout = float(idle_timeout)
        self.max_active_flows = int(max_active_flows)
        self.dropped_packets = 0
        self.flows = {}
        self.expiry_heap = []

    @staticmethod
    def _flow_key(protocol, source, destination):
        endpoints = sorted((source, destination))
        return protocol, endpoints[0], endpoints[1]

    def observe(self, packet, features):
        timestamp = float(getattr(packet, "time", time.time()))
        completed = self.expire(timestamp)
        protocol = features["protocol"]

        if protocol not in {"TCP", "UDP"}:
            return completed

        source = (features["source_ip"], features["source_port"])
        destination = (
            features["destination_ip"],
            features["destination_port"],
        )
        if source[1] is None or destination[1] is None:
            return completed

        key = self._flow_key(protocol, source, destination)
        flow = self.flows.get(key)
        if flow is None:
            if len(self.flows) >= self.max_active_flows:
                self.dropped_packets += 1
                return completed
            flow = _Flow(
                protocol=protocol,
                forward_source=source,
                forward_destination=destination,
                first_seen=timestamp,
                last_seen=timestamp,
            )
            self.flows[key] = flow

        direction = 0 if source == flow.forward_source else 1
        transport = packet[TCP] if protocol == "TCP" else packet[UDP]
        payload_length = len(bytes(transport.payload))
        header_length = (
            int(transport.dataofs or 5) * 4
            if protocol == "TCP"
            else 8
        )
        tcp_flags = int(transport.flags) if protocol == "TCP" else None
        window = int(transport.window) if protocol == "TCP" else None

        flow.add_packet(
            timestamp=timestamp,
            direction=direction,
            payload_length=payload_length,
            header_length=header_length,
            flags=tcp_flags,
            window=window,
        )
        heapq.heappush(self.expiry_heap, (flow.last_seen, key))
        if len(self.expiry_heap) > max(1000, 2 * len(self.flows)):
            self.expiry_heap = [
                (active_flow.last_seen, active_key)
                for active_key, active_flow in self.flows.items()
            ]
            heapq.heapify(self.expiry_heap)
        return completed

    def expire(self, now=None):
        if now is None:
            now = time.time()
        completed = []

        while self.expiry_heap:
            last_seen, key = self.expiry_heap[0]
            flow = self.flows.get(key)

            if flow is None or flow.last_seen != last_seen:
                heapq.heappop(self.expiry_heap)
                continue

            if now - last_seen <= self.idle_timeout:
                break

            heapq.heappop(self.expiry_heap)
            del self.flows[key]
            completed.append((flow, flow.features()))

        return completed

    def flush(self):
        completed = [
            (flow, flow.features())
            for flow in self.flows.values()
        ]
        self.flows.clear()
        self.expiry_heap.clear()
        return completed


class CICFlowModel:
    def __init__(self, model_file=MODEL_FILE):
        if not model_file.exists():
            raise FileNotFoundError(f"CIC model not found: {model_file}")

        self.model = joblib.load(model_file)
        self.feature_names = list(
            getattr(self.model, "feature_names_in_", [])
        )
        if self.feature_names != CIC_FEATURES:
            raise ValueError(
                "CIC model feature schema does not match the live flow "
                "extractor. Retrain or use the matching model artifact."
            )
        self.model.named_steps["classifier"].n_jobs = 1

    def predict(self, features):
        return self.predict_many([features])[0]

    def predict_many(self, feature_rows):
        if not feature_rows:
            return []

        rows = pd.DataFrame(
            [
                [features[name] for name in self.feature_names]
                for features in feature_rows
            ],
            columns=self.feature_names,
        )
        probabilities = self.model.predict_proba(rows)
        classes = list(self.model.classes_)
        results = []

        for row_probabilities in probabilities:
            best_index = max(
                range(len(row_probabilities)),
                key=row_probabilities.__getitem__,
            )
            results.append({
                "prediction": str(classes[best_index]),
                "confidence": float(row_probabilities[best_index]),
                "probabilities": {
                    str(name): float(probability)
                    for name, probability in zip(classes, row_probabilities)
                },
            })

        return results


class FlowModelMonitor:
    def __init__(self, predictor=None, idle_timeout=FLOW_IDLE_TIMEOUT_SECONDS):
        self.tracker = CICFlowTracker(idle_timeout=idle_timeout)
        self.predictor = (
            predictor if predictor is not None else CICFlowModel()
        )
        self.lock = RLock()

    def observe_packet(self, packet, features):
        with self.lock:
            completed = self.tracker.observe(packet, features)
        return self._classify(completed)

    def expire(self, now=None):
        with self.lock:
            completed = self.tracker.expire(now)
        return self._classify(completed)

    def flush(self):
        with self.lock:
            completed = self.tracker.flush()
        return self._classify(completed)

    def _classify(self, completed_flows):
        if not completed_flows:
            return []

        feature_rows = [feature_row for _, feature_row in completed_flows]
        results = self.predictor.predict_many(feature_rows)
        if len(results) != len(completed_flows):
            raise RuntimeError(
                "Model returned a different number of predictions "
                "than completed flows."
            )
        predictions = []
        for (flow, _), result in zip(completed_flows, results):
            event = {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "protocol": flow.protocol,
                "source_ip": flow.forward_source[0],
                "source_port": flow.forward_source[1],
                "destination_ip": flow.forward_destination[0],
                "destination_port": flow.forward_destination[1],
                "prediction": result["prediction"],
                "confidence": result["confidence"],
                "probabilities": result["probabilities"],
                "feature_extractor": "experimental_in_process_cic_style",
            }
            _log_prediction(event)
            predictions.append(event)
        return predictions
