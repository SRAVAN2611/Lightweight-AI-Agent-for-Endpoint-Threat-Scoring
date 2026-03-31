from __future__ import annotations

from typing import Any


class SignatureEngine:
    """Applies deterministic threat signatures for high-confidence early detections."""

    def analyze(self, record: dict[str, Any]) -> dict[str, Any]:
        score = 0.0
        matched_signatures: list[str] = []
        reasons: list[str] = []
        threat_votes = {"benign": 0.0, "ddos": 0.0, "port_scan": 0.0, "malware": 0.0}

        if record["packet_rate"] >= 900:
            score += 38
            matched_signatures.append("Volumetric traffic surge")
            reasons.append("High traffic rate exceeds the DDoS signature threshold.")
            threat_votes["ddos"] += 2.6

        if record["port_activity"] >= 16 or record["suspicious_port_hits"] >= 4:
            score += 24
            matched_signatures.append("Wide port surface probing")
            reasons.append("Multiple ports are being touched in a short interval.")
            threat_votes["port_scan"] += 2.2

        if record["connection_frequency"] >= 220 and record["failed_connections"] >= 40:
            score += 18
            matched_signatures.append("Aggressive connection churn")
            reasons.append("Connection churn and failure rate resemble reconnaissance or flooding.")
            threat_votes["port_scan"] += 1.5
            threat_votes["ddos"] += 1.1

        if record["cpu_usage"] >= 84 and record["process_risk"] >= 65:
            score += 28
            matched_signatures.append("Endpoint resource abuse")
            reasons.append("CPU pressure plus risky processes match malware-like behavior.")
            threat_votes["malware"] += 2.5

        if 4444 in record["suspicious_ports"] or 445 in record["suspicious_ports"]:
            score += 10
            matched_signatures.append("Suspicious control port access")
            reasons.append("A high-risk port associated with lateral movement or C2 is active.")
            threat_votes["malware"] += 1.0
            threat_votes["port_scan"] += 0.7

        score = min(100.0, score)
        dominant_threat = max(threat_votes, key=threat_votes.get)
        if score < 15:
            dominant_threat = "benign"

        return {
            "score": round(score, 2),
            "matched_signatures": matched_signatures,
            "reasons": reasons,
            "threat_bias": threat_votes,
            "threat_type": dominant_threat,
        }
