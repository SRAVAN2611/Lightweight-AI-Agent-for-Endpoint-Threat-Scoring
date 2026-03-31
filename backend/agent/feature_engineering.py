from __future__ import annotations

import socket
from collections import deque
from datetime import datetime, timezone
from typing import Any


FEATURE_COLUMNS = [
    "packet_rate",
    "port_activity",
    "cpu_usage",
    "cpu_spike",
    "connection_frequency",
    "failed_connections",
    "suspicious_port_hits",
    "process_risk",
    "memory_usage",
]


class FeatureEngineer:
    """Transforms raw telemetry into a stable feature contract for every engine."""

    def __init__(self, history_size: int = 50) -> None:
        self.packet_baseline = deque(maxlen=history_size)
        self.connection_baseline = deque(maxlen=history_size)

    def build_feature_record(
        self,
        network_snapshot: dict[str, Any],
        system_snapshot: dict[str, Any],
        process_snapshot: dict[str, Any],
        simulation_event: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        packet_rate = float(network_snapshot["packet_rate"])
        connection_frequency = float(network_snapshot["connection_frequency"])
        self.packet_baseline.append(packet_rate)
        self.connection_baseline.append(connection_frequency)

        packet_average = sum(self.packet_baseline) / len(self.packet_baseline)
        connection_average = sum(self.connection_baseline) / len(self.connection_baseline)
        baseline_deviation = (
            abs(packet_rate - packet_average) * 0.6 + abs(connection_frequency - connection_average) * 0.4
        )

        feature_record = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "host": socket.gethostname(),
            "scenario": simulation_event["kind"] if simulation_event else "normal",
            "source_ip": network_snapshot["source_ip"],
            "packet_rate": packet_rate,
            "port_activity": float(network_snapshot["port_activity"]),
            "cpu_usage": float(system_snapshot["cpu_usage"]),
            "cpu_spike": float(system_snapshot["cpu_spike"]),
            "connection_frequency": connection_frequency,
            "failed_connections": float(network_snapshot["failed_connections"]),
            "suspicious_port_hits": float(network_snapshot["suspicious_port_hits"]),
            "process_risk": float(process_snapshot["process_risk"]),
            "memory_usage": float(system_snapshot["memory_usage"]),
            "baseline_deviation": round(baseline_deviation, 2),
            "top_ports": network_snapshot["top_ports"],
            "suspicious_ports": network_snapshot["suspicious_ports"],
            "protocol_distribution": network_snapshot["protocol_distribution"],
            "attack_map": network_snapshot["attack_map"],
            "top_processes": process_snapshot["top_processes"],
            "suspicious_processes": process_snapshot["suspicious_processes"],
            "candidate_process": process_snapshot["candidate_process"],
            "active_connections": int(system_snapshot["active_connections"]),
            "process_count": int(system_snapshot["process_count"]),
            "sensor_mode": network_snapshot["sensor_mode"],
        }
        feature_record["feature_vector"] = [feature_record[column] for column in FEATURE_COLUMNS]
        return feature_record
