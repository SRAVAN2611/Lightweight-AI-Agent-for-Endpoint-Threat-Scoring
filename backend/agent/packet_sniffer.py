from __future__ import annotations

import os
import random
from collections import deque
from typing import Any

try:
    from scapy.all import AsyncSniffer  # type: ignore
except Exception:  # pragma: no cover - optional dependency/runtime privilege
    AsyncSniffer = None


PUBLIC_ATTACK_SOURCES = [
    {"label": "Frankfurt", "x": 0.19, "y": 0.31},
    {"label": "Singapore", "x": 0.76, "y": 0.58},
    {"label": "Virginia", "x": 0.28, "y": 0.36},
    {"label": "Sao Paulo", "x": 0.35, "y": 0.73},
    {"label": "Sydney", "x": 0.86, "y": 0.76},
    {"label": "Tokyo", "x": 0.82, "y": 0.42},
]

SUSPICIOUS_PORTS = {21, 22, 23, 25, 53, 135, 139, 445, 1433, 3306, 3389, 4444, 5900, 8080}


class PacketSniffer:
    """Collects network telemetry with an opt-in scapy mode and a simulator fallback."""

    def __init__(self, history_size: int = 60) -> None:
        self.packet_history = deque(maxlen=history_size)
        self._scapy_enabled = AsyncSniffer is not None and os.getenv("CYBERSHIELD_ENABLE_SCAPY") == "1"

    def capture_snapshot(self, simulation_event: dict[str, Any] | None = None) -> dict[str, Any]:
        if simulation_event:
            snapshot = self._build_simulated_snapshot(simulation_event)
        elif self._scapy_enabled:
            snapshot = self._capture_with_scapy()
        else:
            snapshot = self._build_baseline_snapshot()

        self.packet_history.append(snapshot["packet_rate"])
        baseline_rate = sum(self.packet_history) / max(1, len(self.packet_history))
        snapshot["packet_rate_delta"] = round(snapshot["packet_rate"] - baseline_rate, 2)
        snapshot["sensor_mode"] = "scapy" if self._scapy_enabled and not simulation_event else "simulated"
        return snapshot

    def _capture_with_scapy(self) -> dict[str, Any]:
        try:
            sniffer = AsyncSniffer(store=True)
            sniffer.start()
            sniffer.join(timeout=0.75)
            packets = sniffer.stop() or []
            ports: list[int] = []
            protocol_distribution = {"TCP": 0, "UDP": 0, "ICMP": 0, "OTHER": 0}
            for packet in packets:
                if hasattr(packet, "dport"):
                    ports.append(int(packet.dport))
                if packet.haslayer("TCP"):
                    protocol_distribution["TCP"] += 1
                elif packet.haslayer("UDP"):
                    protocol_distribution["UDP"] += 1
                elif packet.haslayer("ICMP"):
                    protocol_distribution["ICMP"] += 1
                else:
                    protocol_distribution["OTHER"] += 1

            return self._compose_snapshot(
                packet_rate=max(1, len(packets) * 12),
                ports=ports or [80, 443],
                connection_frequency=max(6, len(set(ports)) * 2),
                failed_connections=random.randint(0, 4),
                source_ip=self._random_public_ip(),
                protocol_distribution=protocol_distribution,
                attack_points=[],
            )
        except Exception:
            return self._build_baseline_snapshot()

    def _build_baseline_snapshot(self) -> dict[str, Any]:
        primary_ports = random.choices([80, 443, 53, 22, 8080, 3306], weights=[8, 8, 4, 2, 3, 1], k=8)
        return self._compose_snapshot(
            packet_rate=random.randint(22, 96),
            ports=primary_ports,
            connection_frequency=random.randint(8, 48),
            failed_connections=random.randint(0, 5),
            source_ip=self._random_public_ip(),
            protocol_distribution={"TCP": 58, "UDP": 27, "ICMP": 5, "OTHER": 10},
            attack_points=[],
        )

    def _build_simulated_snapshot(self, simulation_event: dict[str, Any]) -> dict[str, Any]:
        kind = simulation_event["kind"]
        source_ip = simulation_event.get("source_ip", self._random_public_ip())

        if kind == "ddos":
            ports = random.choices([80, 443, 8080, 53], weights=[10, 10, 6, 2], k=24)
            return self._compose_snapshot(
                packet_rate=random.randint(1200, 2400),
                ports=ports,
                connection_frequency=random.randint(350, 900),
                failed_connections=random.randint(80, 210),
                source_ip=source_ip,
                protocol_distribution={"TCP": 64, "UDP": 28, "ICMP": 5, "OTHER": 3},
                attack_points=random.sample(PUBLIC_ATTACK_SOURCES, k=3),
            )

        if kind == "port_scan":
            scan_ports = [21, 22, 23, 25, 53, 80, 110, 135, 139, 445, 1433, 3306, 3389, 4444, 5900, 8080]
            ports = random.sample(scan_ports, k=random.randint(10, min(len(scan_ports), 16)))
            ports.extend(random.sample(range(1024, 9000), k=random.randint(8, 18)))
            return self._compose_snapshot(
                packet_rate=random.randint(220, 520),
                ports=ports,
                connection_frequency=random.randint(180, 360),
                failed_connections=random.randint(45, 140),
                source_ip=source_ip,
                protocol_distribution={"TCP": 88, "UDP": 7, "ICMP": 1, "OTHER": 4},
                attack_points=[random.choice(PUBLIC_ATTACK_SOURCES)],
            )

        if kind == "malware":
            ports = random.choices([4444, 445, 8080, 53, 3389], weights=[8, 4, 5, 4, 3], k=12)
            return self._compose_snapshot(
                packet_rate=random.randint(140, 360),
                ports=ports,
                connection_frequency=random.randint(90, 180),
                failed_connections=random.randint(20, 65),
                source_ip=source_ip,
                protocol_distribution={"TCP": 72, "UDP": 18, "ICMP": 2, "OTHER": 8},
                attack_points=[random.choice(PUBLIC_ATTACK_SOURCES)],
            )

        return self._build_baseline_snapshot()

    def _compose_snapshot(
        self,
        packet_rate: int,
        ports: list[int],
        connection_frequency: int,
        failed_connections: int,
        source_ip: str,
        protocol_distribution: dict[str, int],
        attack_points: list[dict[str, Any]],
    ) -> dict[str, Any]:
        unique_ports = sorted(set(ports))
        top_ports = self._top_ports(ports)
        suspicious_hits = [port for port in unique_ports if port in SUSPICIOUS_PORTS]
        return {
            "packet_rate": packet_rate,
            "port_activity": len(unique_ports),
            "top_ports": top_ports,
            "suspicious_port_hits": len(suspicious_hits),
            "suspicious_ports": suspicious_hits,
            "connection_frequency": connection_frequency,
            "failed_connections": failed_connections,
            "source_ip": source_ip,
            "protocol_distribution": protocol_distribution,
            "attack_map": attack_points,
        }

    @staticmethod
    def _top_ports(ports: list[int]) -> list[int]:
        counts: dict[int, int] = {}
        for port in ports:
            counts[port] = counts.get(port, 0) + 1
        return [port for port, _ in sorted(counts.items(), key=lambda item: item[1], reverse=True)[:5]]

    @staticmethod
    def _random_public_ip() -> str:
        first_octet = random.choice([8, 23, 31, 45, 52, 61, 77, 92, 103, 134, 172, 185, 203])
        return ".".join(
            [
                str(first_octet),
                str(random.randint(1, 254)),
                str(random.randint(1, 254)),
                str(random.randint(1, 254)),
            ]
        )
