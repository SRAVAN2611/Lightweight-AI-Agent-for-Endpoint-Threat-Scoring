from __future__ import annotations

import random
from typing import Any

import psutil


SUSPICIOUS_PROCESS_MARKERS = {
    "powershell",
    "cmd",
    "wmic",
    "psexec",
    "mimikatz",
    "ransom",
    "payload",
    "injector",
    "miner",
    "reverse",
}


class ProcessTracker:
    """Builds a compact process risk snapshot without heavy endpoint instrumentation."""

    def capture_snapshot(self, simulation_event: dict[str, Any] | None = None) -> dict[str, Any]:
        processes: list[dict[str, Any]] = []
        suspicious_processes: list[dict[str, Any]] = []

        try:
            for proc in psutil.process_iter(["pid", "name", "cpu_percent", "memory_percent"]):
                info = proc.info
                name = (info.get("name") or "unknown").lower()
                entry = {
                    "pid": int(info.get("pid") or 0),
                    "name": name,
                    "cpu_percent": round(float(info.get("cpu_percent") or 0.0), 2),
                    "memory_percent": round(float(info.get("memory_percent") or 0.0), 2),
                }
                processes.append(entry)
                if any(marker in name for marker in SUSPICIOUS_PROCESS_MARKERS):
                    suspicious_processes.append(entry)
        except Exception:
            processes = []
            suspicious_processes = []

        if simulation_event and simulation_event["kind"] == "malware":
            injected = {
                "pid": random.randint(4000, 9000),
                "name": "ransom-lite.exe",
                "cpu_percent": round(random.uniform(34.0, 82.0), 2),
                "memory_percent": round(random.uniform(1.8, 6.4), 2),
            }
            shell = {
                "pid": random.randint(4000, 9000),
                "name": "powershell-enc.exe",
                "cpu_percent": round(random.uniform(8.0, 22.0), 2),
                "memory_percent": round(random.uniform(0.3, 1.6), 2),
            }
            processes.extend([injected, shell])
            suspicious_processes.extend([injected, shell])

        processes = sorted(processes, key=lambda item: item["cpu_percent"], reverse=True)[:8]
        suspicious_processes = sorted(suspicious_processes, key=lambda item: item["cpu_percent"], reverse=True)[:5]

        hottest_process_cpu = processes[0]["cpu_percent"] if processes else 0.0
        process_risk = min(100.0, len(suspicious_processes) * 22 + hottest_process_cpu * 0.7)
        candidate = suspicious_processes[0] if suspicious_processes else (processes[0] if processes else None)

        return {
            "top_processes": processes,
            "suspicious_processes": suspicious_processes,
            "process_risk": round(process_risk, 2),
            "candidate_process": candidate,
        }
