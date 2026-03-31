from __future__ import annotations

from typing import Any


class FusionEngine:
    """Combines every engine into a single operational threat score."""

    @staticmethod
    def _severity(score: float) -> str:
        if score >= 85:
            return "critical"
        if score >= 70:
            return "high"
        if score >= 45:
            return "medium"
        if score >= 20:
            return "low"
        return "info"

    def fuse(
        self,
        signature_result: dict[str, Any],
        anomaly_result: dict[str, Any],
        behavior_result: dict[str, Any],
    ) -> dict[str, Any]:
        base_score = (
            signature_result["score"] * 0.45
            + anomaly_result["score"] * 0.22
            + behavior_result["score"] * 0.33
        )
        consensus = sum(
            [
                1 if signature_result["score"] >= 35 else 0,
                1 if anomaly_result["is_anomalous"] else 0,
                1 if behavior_result["score"] >= 45 else 0,
            ]
        )
        final_score = min(100.0, base_score + consensus * 6.5)

        threat_totals = {
            key: signature_result["threat_bias"].get(key, 0.0) + behavior_result["threat_bias"].get(key, 0.0)
            for key in {"benign", "ddos", "port_scan", "malware"}
        }
        threat_type = max(threat_totals, key=threat_totals.get)
        if final_score < 18:
            threat_type = "benign"

        return {
            "score": round(final_score, 2),
            "severity": self._severity(final_score),
            "threat_type": threat_type,
            "consensus_level": consensus,
            "engine_breakdown": {
                "signature": signature_result["score"],
                "anomaly": anomaly_result["score"],
                "behavior": behavior_result["score"],
            },
        }
