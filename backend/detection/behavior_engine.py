from __future__ import annotations

from typing import Any


class BehaviorEngine:
    """Scores how abnormal the host behavior looks even without a hard signature hit."""

    def analyze(self, record: dict[str, Any]) -> dict[str, Any]:
        ddos_pressure = (
            record["packet_rate"] / 25
            + record["connection_frequency"] / 18
            + record["failed_connections"] * 0.35
        )
        recon_pressure = record["port_activity"] * 4.6 + record["suspicious_port_hits"] * 8.5
        malware_pressure = record["cpu_usage"] * 0.35 + record["cpu_spike"] * 1.35 + record["process_risk"] * 0.75

        score = min(100.0, ddos_pressure * 0.35 + recon_pressure * 0.25 + malware_pressure * 0.4)
        patterns: list[str] = []
        if ddos_pressure >= 55:
            patterns.append("Traffic amplification pattern")
        if recon_pressure >= 50:
            patterns.append("Reconnaissance fan-out pattern")
        if malware_pressure >= 60:
            patterns.append("Process-driven resource abuse pattern")

        threat_bias = {
            "benign": max(0.0, 100.0 - score) / 40.0,
            "ddos": ddos_pressure / 35.0,
            "port_scan": recon_pressure / 35.0,
            "malware": malware_pressure / 35.0,
        }

        return {
            "score": round(score, 2),
            "patterns": patterns,
            "threat_bias": threat_bias,
        }
