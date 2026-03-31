from __future__ import annotations

import asyncio
from collections import deque
from contextlib import suppress
from pathlib import Path
from typing import Any
from uuid import uuid4

from fastapi import APIRouter, Request
from fastapi.responses import FileResponse

from backend.agent.feature_engineering import FeatureEngineer
from backend.agent.packet_sniffer import PacketSniffer
from backend.agent.process_tracker import ProcessTracker
from backend.agent.system_monitor import SystemMonitor
from backend.api.websocket import manager
from backend.detection.anomaly_model import AnomalyModel
from backend.detection.behavior_engine import BehaviorEngine
from backend.detection.fusion_engine import FusionEngine
from backend.detection.signature_engine import SignatureEngine
from backend.explainability.explain import ExplainabilityEngine
from backend.response.auto_response import AutoResponseEngine
from backend.utils.logger import SecurityLogger
from simulations.ddos_simulator import DDoSSimulator
from simulations.malware_simulator import MalwareSimulator
from simulations.port_scan_simulator import PortScanSimulator


PROJECT_ROOT = Path(__file__).resolve().parents[2]
FRONTEND_PATH = PROJECT_ROOT / "frontend" / "index.html"

router = APIRouter()


class LightweightAIAgent:
    """Coordinates data collection, scoring, explainability, and streaming."""

    def __init__(self, logger: SecurityLogger) -> None:
        self.logger = logger
        self.packet_sniffer = PacketSniffer()
        self.system_monitor = SystemMonitor()
        self.process_tracker = ProcessTracker()
        self.feature_engineer = FeatureEngineer()
        self.signature_engine = SignatureEngine()
        self.anomaly_model = AnomalyModel()
        self.behavior_engine = BehaviorEngine()
        self.fusion_engine = FusionEngine()
        self.explainer = ExplainabilityEngine()
        self.auto_response = AutoResponseEngine()

        self.monitoring_active = False
        self.interval_seconds = 1.2
        self._task: asyncio.Task[None] | None = None
        self._simulation_queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
        self.recent_scores: deque[float] = deque(maxlen=40)
        self.telemetry_count = 0
        self.last_event: dict[str, Any] | None = None

    async def start(self) -> None:
        if not self._task:
            self._task = asyncio.create_task(self._run_loop())

    async def shutdown(self) -> None:
        if self._task:
            self._task.cancel()
            with suppress(asyncio.CancelledError):
                await self._task
            self._task = None

    async def set_monitoring(self, enabled: bool) -> dict[str, Any]:
        self.monitoring_active = enabled
        await manager.broadcast_json({"type": "status", "payload": self.get_status()})
        return self.get_status()

    async def trigger_simulation(self, kind: str) -> dict[str, Any]:
        simulators = {
            "ddos": DDoSSimulator,
            "port_scan": PortScanSimulator,
            "malware": MalwareSimulator,
        }
        simulation = simulators[kind].generate_event()
        await self._simulation_queue.put(simulation)
        await manager.broadcast_json(
            {
                "type": "toast",
                "payload": {
                    "title": "Simulation queued",
                    "message": simulation["title"],
                    "kind": kind,
                },
            }
        )
        return {"queued": True, "simulation": simulation}

    def get_status(self) -> dict[str, Any]:
        average_risk = sum(self.recent_scores) / len(self.recent_scores) if self.recent_scores else 0.0
        security_score = max(0, min(100, 100 - average_risk * 0.78))
        return {
            "monitoring_active": self.monitoring_active,
            "telemetry_count": self.telemetry_count,
            "websocket_clients": manager.client_count,
            "security_score": round(security_score, 2),
            "last_event": self.last_event,
            "storage": self.logger.summary(),
        }

    def recent_events(self, limit: int = 25) -> list[dict[str, Any]]:
        return self.logger.list_recent(limit=limit)

    async def _run_loop(self) -> None:
        while True:
            if not self.monitoring_active and self._simulation_queue.empty():
                await asyncio.sleep(0.35)
                continue

            simulation_event = None
            if not self._simulation_queue.empty():
                simulation_event = await self._simulation_queue.get()

            event = self._process_snapshot(simulation_event)
            self.last_event = event
            self.telemetry_count += 1
            self.recent_scores.append(event["threat_score"])
            self.logger.log_event(event)

            await manager.broadcast_json({"type": "telemetry", "payload": event})
            await manager.broadcast_json({"type": "status", "payload": self.get_status()})

            await asyncio.sleep(0.45 if simulation_event else self.interval_seconds)

    def _process_snapshot(self, simulation_event: dict[str, Any] | None) -> dict[str, Any]:
        network_snapshot = self.packet_sniffer.capture_snapshot(simulation_event)
        system_snapshot = self.system_monitor.capture_snapshot(simulation_event)
        process_snapshot = self.process_tracker.capture_snapshot(simulation_event)

        feature_record = self.feature_engineer.build_feature_record(
            network_snapshot,
            system_snapshot,
            process_snapshot,
            simulation_event,
        )
        signature_result = self.signature_engine.analyze(feature_record)
        anomaly_result = self.anomaly_model.score(feature_record)
        behavior_result = self.behavior_engine.analyze(feature_record)
        fusion_result = self.fusion_engine.fuse(signature_result, anomaly_result, behavior_result)
        explainability = self.explainer.build(
            feature_record,
            signature_result,
            anomaly_result,
            behavior_result,
            fusion_result,
        )
        response = self.auto_response.decide(fusion_result, feature_record)

        security_score = max(0.0, 100.0 - fusion_result["score"] * 0.82)
        return {
            "event_id": str(uuid4()),
            "timestamp": feature_record["timestamp"],
            "host": feature_record["host"],
            "source_ip": feature_record["source_ip"],
            "scenario": feature_record["scenario"],
            "sensor_mode": feature_record["sensor_mode"],
            "threat_type": fusion_result["threat_type"],
            "severity": fusion_result["severity"],
            "threat_score": fusion_result["score"],
            "security_score": round(security_score, 2),
            "status": "alert" if fusion_result["score"] >= 45 else "stable",
            "metrics": {
                "packet_rate": feature_record["packet_rate"],
                "port_activity": feature_record["port_activity"],
                "cpu_usage": feature_record["cpu_usage"],
                "cpu_spike": feature_record["cpu_spike"],
                "connection_frequency": feature_record["connection_frequency"],
                "memory_usage": feature_record["memory_usage"],
                "failed_connections": feature_record["failed_connections"],
                "process_risk": feature_record["process_risk"],
            },
            "top_ports": feature_record["top_ports"],
            "protocol_distribution": feature_record["protocol_distribution"],
            "processes": feature_record["top_processes"],
            "attack_map": feature_record["attack_map"],
            "detection": {
                "signature": signature_result,
                "anomaly": anomaly_result,
                "behavior": behavior_result,
                "fusion": fusion_result,
            },
            "explainability": explainability,
            "response": response,
            "forensics": {
                "ip": feature_record["source_ip"],
                "time": feature_record["timestamp"],
                "severity": fusion_result["severity"],
                "action": response["summary"],
            },
        }


def get_orchestrator(request: Request) -> LightweightAIAgent:
    return request.app.state.orchestrator


@router.get("/", include_in_schema=False)
async def dashboard() -> FileResponse:
    return FileResponse(FRONTEND_PATH)


@router.get("/api/health")
async def health(request: Request) -> dict[str, Any]:
    orchestrator = get_orchestrator(request)
    return {
        "ok": True,
        "service": "Lightweight AI Agent for Endpoint Threat Scoring",
        "status": orchestrator.get_status(),
    }


@router.get("/api/status")
async def status(request: Request) -> dict[str, Any]:
    return get_orchestrator(request).get_status()


@router.get("/api/events")
async def events(request: Request, limit: int = 25) -> dict[str, Any]:
    return {"events": get_orchestrator(request).recent_events(limit=max(1, min(limit, 100)))}


@router.post("/api/monitoring/start")
async def start_monitoring(request: Request) -> dict[str, Any]:
    status_payload = await get_orchestrator(request).set_monitoring(True)
    return {"message": "Monitoring started", "status": status_payload}


@router.post("/api/monitoring/stop")
async def stop_monitoring(request: Request) -> dict[str, Any]:
    status_payload = await get_orchestrator(request).set_monitoring(False)
    return {"message": "Monitoring stopped", "status": status_payload}


@router.post("/api/simulate/ddos")
async def simulate_ddos(request: Request) -> dict[str, Any]:
    return await get_orchestrator(request).trigger_simulation("ddos")


@router.post("/api/simulate/port-scan")
async def simulate_port_scan(request: Request) -> dict[str, Any]:
    return await get_orchestrator(request).trigger_simulation("port_scan")


@router.post("/api/simulate/malware")
async def simulate_malware(request: Request) -> dict[str, Any]:
    return await get_orchestrator(request).trigger_simulation("malware")
