from __future__ import annotations

import random
from collections import deque
from typing import Any

import psutil


class SystemMonitor:
    """Captures lightweight host telemetry and tracks drift from the recent baseline."""

    def __init__(self, history_size: int = 30) -> None:
        self.cpu_history = deque(maxlen=history_size)

    def capture_snapshot(self, simulation_event: dict[str, Any] | None = None) -> dict[str, Any]:
        cpu_usage = psutil.cpu_percent(interval=0.15)
        memory_usage = psutil.virtual_memory().percent
        process_count = len(psutil.pids())
        active_connections = self._safe_connection_count()

        if simulation_event and simulation_event["kind"] == "malware":
            cpu_usage = max(cpu_usage, random.randint(82, 98))
            memory_usage = min(99.0, memory_usage + random.uniform(6.5, 14.0))
            active_connections += random.randint(18, 40)
        elif simulation_event and simulation_event["kind"] == "ddos":
            active_connections += random.randint(25, 65)
        elif simulation_event and simulation_event["kind"] == "port_scan":
            active_connections += random.randint(12, 30)

        previous_average = sum(self.cpu_history) / len(self.cpu_history) if self.cpu_history else cpu_usage
        cpu_spike = max(0.0, cpu_usage - previous_average)
        self.cpu_history.append(cpu_usage)

        return {
            "cpu_usage": round(cpu_usage, 2),
            "cpu_spike": round(cpu_spike, 2),
            "memory_usage": round(memory_usage, 2),
            "process_count": process_count,
            "active_connections": active_connections,
        }

    @staticmethod
    def _safe_connection_count() -> int:
        try:
            return len(psutil.net_connections(kind="inet"))
        except Exception:
            return random.randint(12, 32)
