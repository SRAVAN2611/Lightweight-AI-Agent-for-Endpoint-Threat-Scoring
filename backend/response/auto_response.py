from __future__ import annotations

from typing import Any

from backend.response.mitigation import MitigationEngine


class AutoResponseEngine:
    """Maps high-confidence findings to safe, simulated SOC actions."""

    def __init__(self) -> None:
        self.mitigation = MitigationEngine()

    def decide(self, fusion_result: dict[str, Any], record: dict[str, Any]) -> dict[str, Any]:
        actions: list[dict[str, Any]] = []
        severity = fusion_result["severity"]
        threat_type = fusion_result["threat_type"]

        if severity in {"critical", "high"}:
            actions.append(self.mitigation.block_ip(record["source_ip"]))
            actions.append(self.mitigation.isolate_host(record["host"]))
            if threat_type == "malware" and record.get("candidate_process"):
                actions.append(self.mitigation.kill_process(record["candidate_process"]["name"]))
        elif severity == "medium":
            actions.append(
                {
                    "action": "tighten_monitoring",
                    "target": record["host"],
                    "status": "simulated",
                    "details": "Telemetry sampling increased and watchlist created.",
                }
            )
        else:
            actions.append(
                {
                    "action": "log_only",
                    "target": record["host"],
                    "status": "simulated",
                    "details": "Event archived for analyst triage.",
                }
            )

        return {
            "automated": severity in {"critical", "high", "medium"},
            "mode": "simulated",
            "actions": actions,
            "summary": "; ".join(action["action"] for action in actions),
        }
