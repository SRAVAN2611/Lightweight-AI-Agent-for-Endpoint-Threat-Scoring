from __future__ import annotations

from typing import Any


class ExplainabilityEngine:
    """Builds analyst-friendly reasons, confidence, and feature attribution bars."""

    def build(
        self,
        record: dict[str, Any],
        signature_result: dict[str, Any],
        anomaly_result: dict[str, Any],
        behavior_result: dict[str, Any],
        fusion_result: dict[str, Any],
    ) -> dict[str, Any]:
        reasons = list(signature_result["reasons"])

        if record["packet_rate"] >= 900:
            reasons.append("High traffic rate suggests a flood or burst campaign.")
        if record["suspicious_port_hits"] >= 3:
            reasons.append("Suspicious ports were touched repeatedly in the same window.")
        if anomaly_result["is_anomalous"]:
            reasons.append("The anomaly model classified this snapshot outside the normal baseline.")
        if record["process_risk"] >= 60:
            reasons.append("Process telemetry shows elevated risk markers and abnormal CPU usage.")
        if record["cpu_spike"] >= 20:
            reasons.append("A rapid CPU usage spike points to possible malicious execution.")

        reasons = reasons[:5] or ["Telemetry is within the expected baseline."]
        confidence = min(99.0, 42 + fusion_result["consensus_level"] * 14 + fusion_result["score"] * 0.26)

        raw_importance = {
            "Traffic Rate": record["packet_rate"] * 0.05,
            "Port Activity": record["port_activity"] * 4.5,
            "CPU Spike": record["cpu_spike"] * 2.8,
            "Connection Churn": record["connection_frequency"] * 0.2,
            "Process Risk": record["process_risk"] * 0.9,
        }
        total = sum(raw_importance.values()) or 1.0
        features = [
            {"label": label, "value": round((value / total) * 100, 2)}
            for label, value in sorted(raw_importance.items(), key=lambda item: item[1], reverse=True)
        ]

        return {
            "reasons": reasons,
            "confidence": round(confidence, 2),
            "feature_importance": features,
            "summary": (
                f"{fusion_result['severity'].title()} confidence {fusion_result['threat_type']} assessment with "
                f"{fusion_result['score']:.0f}/100 threat pressure."
            ),
            "behavior_patterns": behavior_result["patterns"],
        }
